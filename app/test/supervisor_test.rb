# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/service_supervisor'
require_relative '../lib/management_isolation'
require_relative '../lib/resource_stats'
require 'open3'
require 'timeout'

class SupervisorTest < GateTest
  def test_management_profile_is_read_only_on_code_and_has_no_broad_system_access
    app, events = %w[application ephemeral].map { |name| Dir.mktmpdir(name) }
    begin
      paths = ManagementIsolation.paths(app, @tmp, events)
      assert_includes paths, [app, Isolation::READ]
      assert_includes paths, ['/usr/bin/curl', Isolation::READ_FILE | Isolation::EXEC] if File.executable?('/usr/bin/curl')
      refute paths.to_h.key?('/usr/bin')
      writes = paths.filter_map { |path, mask| path if mask & Isolation::WRITE != 0 }
      assert_equal [@tmp, events, '/dev/null'].sort, writes.sort
      refute paths.any? { |path, _| %w[/ /tmp /etc /var /sys /proc /run/secrets].include?(path) }
      assert_equal 0, ManagementIsolation::WORK & (Isolation::EXEC | (1 << 6) | (1 << 11))
      assert_equal 0, Isolation::CAP_MASKS[:management] & ((1 << 6) | 1)
      assert_equal 0, Isolation::CAP_MASKS[:angie] & ((1 << 1) | 1)
    ensure
      FileUtils.remove_entry_secure(app)
      FileUtils.remove_entry_secure(events)
    end
  end

  def test_management_grants_validation_binary_execution_without_directory_access
    container, tmp = ENV.values_at('YSNP_CONTAINER', 'TMPDIR')
    ENV['YSNP_CONTAINER'] = '1'
    ENV.delete('TMPDIR')
    file = File.method(:file?)
    realpath = File.method(:realpath)
    debug = AngieIsolation::DEBUG_BINARY
    File.stub(:file?, ->(path) { path == debug || file.call(path) }) do
      [debug, '/tmp/untrusted'].each do |target|
        File.stub(:realpath, ->(path) { path == debug ? target : realpath.call(path) }) do
          paths = ManagementIsolation.paths(Dir.pwd, @tmp, @tmp).to_h
          refute paths.key?('/usr/sbin')
          if target == debug
            assert_equal Isolation::READ_FILE | Isolation::EXEC, paths.fetch(debug)
          else
            refute paths.key?(debug)
          end
        end
      end
    end
  ensure
    ENV['YSNP_CONTAINER'], ENV['TMPDIR'] = container, tmp
  end

  def test_real_management_policy_and_binding_when_kernel_available
    out, err, status = Open3.capture3({'DATA'=>@tmp, 'YSNP_LANDLOCK_MODE'=>'protected'},
      RbConfig.ruby, '--disable=all', '-r./lib/management_isolation', '-e', <<~'CODE')
      Isolation.drop_caps!(:management)
      if Isolation::PRCTL
        status = File.read('/proc/self/status')
        raise unless status[/^NoNewPrivs:\s+(\d+)/, 1] == '1'
        raise unless status[/^CapEff:\s+(\w+)/, 1].hex & ~Isolation::CAP_MASKS[:management] == 0
      end
      unless Isolation.start!
        puts 'unavailable'
        exit
      end
      data = ENV.fetch('DATA')
      app = Dir.pwd
      work = File.join(data, 'scratch')
      Dir.mkdir(work)
      binary = if ENV['YSNP_CONTAINER']
                 File.executable?(AngieIsolation::DEBUG_BINARY) ? AngieIsolation::DEBUG_BINARY : AngieIsolation::INSTALLED
               else
                 AngieIsolation.local_binary
               end
      Isolation.apply_profile!(:management, ManagementIsolation.paths(app, data, work))
      raise unless Isolation.states[:management]
      if binary
        File.write(File.join(work, 'check.conf'), 'pid check.pid; error_log stderr; events {}')
        raise 'Management cannot validate Angie' unless system(binary, '-t', '-p', "#{work}/", '-e', 'stderr',
                                                              '-c', 'check.conf', out: File::NULL)
      end
      raise unless File.read('Gemfile').bytesize.positive?
      File.write(File.join(data, 'test'), 'ok')
      File.rename(File.join(data, 'test'), File.join(work, 'test'))
      raise unless File.read(File.join(work, 'test')) == 'ok'
      [['Gemfile', File::WRONLY], ['/proc/self/environ', File::RDONLY],
       ['bin/boot', File::WRONLY]].each do |path, flags|
        begin
          File.open(path, flags, &:close)
          raise 'Unexpected access'
        rescue Errno::EACCES
        end
      end
      puts 'enforced'
    CODE
    assert status.success?, err
    assert_equal (Isolation.kernel_abi < 3 ? 'unavailable' : 'enforced'), out.strip
    warn "Management kernel policy test: #{out.strip}"
  end

  def test_supervisor_reports_only_owned_processes_and_rejects_unrecognized_operations
    # The disposable client uses the real private channel. No public socket,
    # package registry or persistent installation participates.
    app = File.expand_path('..', __dir__)
    script = <<~'CODE'
      require './lib/supervisor'
      require './lib/isolation'
      require './lib/resource_stats'
      Supervisor.attach!
      raise unless Supervisor.connected?
      raise unless Supervisor.request('unknown') == 'unsafe'
      raise unless Supervisor.angie('nginx-state') == [nil, nil, nil]
      raise unless Supervisor.request("patch-confirm\nextra") == 'unsafe'
      begin
        Supervisor.request('x' * 97)
        raise 'Oversize command accepted'
      rescue ArgumentError
      end
      result = Supervisor.metrics(Process.ppid, nil)
      raise unless result.key?(Process.pid) && !result.key?(Process.ppid)
      Isolation.report(:management, true)
      sample = ResourceStats.new.sample(nil)
      raise unless sample[:ruby_management_rss_bytes].positive?
      raise unless Supervisor.rotated_token == 'x' * 32
    CODE
    file = File.join(@tmp, 'token')
    File.write(file, 'x' * 32)
    env = {'DATA'=>@tmp, 'YSNP_METRICS_TOKEN_FILE'=>file, 'CLIENT_SCRIPT'=>script, 'YSNP_CONTAINER'=>nil}
    out, err, result = Open3.capture3(env, RbConfig.ruby, '--disable=all', '-r./lib/service_supervisor',
        '-e', "exit ServiceSupervisor.new(AngieService.new).run(RbConfig.ruby, '--disable=all', '-e', ENV.delete('CLIENT_SCRIPT'))", chdir: app)
    assert result.success?, err
    assert_empty out
    refute_includes err, 'x' * 32
  end
end
