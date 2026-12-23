# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative '../lib/gem_maintenance'
require 'open3'

class IsolationTest < GateTest
  def probe(script, mode: '', env: {})
    Open3.capture3({'DATA'=>@tmp, 'YSNP_LANDLOCK_MODE'=>mode}.merge(env),
                   RbConfig.ruby, '--disable=all', '-r./lib/isolation', '-e', script)
  end

  def test_operating_modes_and_restart
    out, err, result = probe(<<~'CODE')
      def Isolation.kernel_abi = 0
      raise if Isolation.start! || !Isolation.blocked?
      Isolation.save('compatibility', ENV.fetch('DATA'))
      raise unless Isolation.pending? && Isolation.blocked?
      Isolation.start!
      raise if Isolation.blocked? || Isolation.pending? || Isolation.available?
      puts Isolation.mode
    CODE
    assert result.success?, err
    assert_equal 'compatibility', out.strip
    assert_equal 0o600, File.stat("#{@tmp}/.landlock-mode").mode & 0o777
    _, err, result = probe('def Isolation.kernel_abi = 0; Isolation.start!', mode:'strict')
    refute result.success?
    assert_includes err, 'Strict mode prevents startup'
    _, _, result = probe('Isolation.start!', mode:'unknown')
    refute result.success?
    _, err, result = probe(<<~'CODE', env:{'YSNP_MASTER_PID'=>'1', 'YSNP_BOOT_POLICY'=>'protected'})
      def Isolation.kernel_abi = 0
      Isolation.start!
      raise unless Isolation.blocked? && Isolation.pending?
    CODE
    assert result.success?, err
    refute_includes Isolation.installer_env.keys, 'DATA'
    refute_includes Isolation.installer_env.keys, 'RUBYOPT'
  end

  def test_binary_syscall_and_enforcement
    return unless Isolation::PRCTL
    # Test binary structure passing even when this kernel lacks Landlock.
    text = "\0" * 4096
    Isolation.with_struct(text) { |ptr| syscall(Isolation::PRCTL == 157 ? 79 : 17, ptr, text.bytesize) }
    assert_equal Dir.pwd, text.delete_suffix("\0").split("\0").first
    File.write("#{@tmp}/secret", 'test')
    home = File.join(@tmp, 'app/gems')
    FileUtils.mkdir_p(home)
    %w[lib nginx bin].each { |name| FileUtils.mkdir_p(File.join(@tmp, 'app', name)) }
    %w[Gemfile Gemfile.lock bin/prepare-gems].each { |name| File.write(File.join(@tmp, 'app', name), '') }
    %w[public relay gems].each do |profile|
      out, err, result = probe(<<~'CODE', env:{'PROFILE'=>profile})
        profile = ENV.fetch('PROFILE').to_sym
        home = File.realpath(File.join(ENV.fetch('DATA'), 'app/gems'))
        secret = File.join(ENV.fetch('DATA'), 'secret')
        raise unless File.read(secret) == 'test'
        if Isolation.kernel_abi < 3
          raise if Isolation.start! || !Isolation.blocked?
          puts 'blocked'
          exit
        end
        raise unless Isolation.start!
        Isolation.restrict!(profile, home)
        begin
          File.read(secret)
          raise 'Allowed a private read'
        rescue Errno::EACCES
        end
        begin
          File.write(secret, 'invalid')
          raise 'Allowed a private write'
        rescue Errno::EACCES
        end
        if profile == :gems
          File.write(File.join(home, 'ok'), 'ok')
          raise unless File.read(File.join(home, '../Gemfile')).empty?
        end
        puts 'enforced'
      CODE
      assert result.success?, "#{profile} failed: #{err}"
      assert_equal Isolation.kernel_abi < 3 ? 'blocked' : 'enforced', out.strip
      assert_equal 'test', File.read("#{@tmp}/secret")
    end
  end

  def test_isolation_metrics_and_no_runtime_probe
    old = Isolation.states.dup
    Isolation.report(:public, true)
    Isolation.report(:seccomp, true)
    Isolation.report(:relay, false)
    Isolation.report(:gems, nil)
    Isolation.stub(:kernel_abi, -> { flunk 'probe on scrape' }) do
      body = Monitoring.new.prometheus
      assert_includes body, 'youshallnotpass_landlock_available '
      assert_includes body, 'youshallnotpass_landlock_enabled{process="public"} 1'
      assert_includes body, 'youshallnotpass_landlock_enabled{process="relay"} 0'
      refute_includes body, 'youshallnotpass_landlock_enabled{process="gems"}'
      assert_includes body, 'youshallnotpass_public_seccomp_enabled 1'
    end
  ensure
    Isolation.states.replace(old)
  end

  def test_protected_cache_miss_does_not_run_installer
    task = GemMaintenance.new(@tmp, [], '0', blocked:true)
    task.define_singleton_method(:usable?) { |_| nil }
    task.define_singleton_method(:command) { |*| raise 'unexpected command' }
    _, warning = capture_io { assert_nil task.ensure_bundle('missing') }
    assert_includes warning, 'Protected mode'
    capture_io { assert_raises(SystemExit) { task.run(update:true) } }
  end

  def test_read_only_registry_check
    task = GemMaintenance.new(@tmp, [], '0', blocked:true)
    http = Object.new
    def http.get(path)
      raise unless path == '/api/v1/versions/example/latest.json'
      yield '{"version":"2.1"}'
      Struct.new(:value).new(nil)
    end
    assert_equal '2.1', task.latest_version(http, 'example')
    http.define_singleton_method(:get) { |_, &block| block.call('a' * 4097) }
    assert_raises(IOError) { task.latest_version(http, 'example') }
  end
end
