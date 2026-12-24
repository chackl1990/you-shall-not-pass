# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/nginx_isolation'
require_relative '../lib/certificates'
require 'open3'

class NginxIsolationTest < GateTest
  def setup
    super
    @runtime = RuntimeDirectory.prepare_nginx(@tmp)
    @events = File.join(@tmp, 'ysnp-events')
    @config = File.join(@tmp, 'nginx')
    FileUtils.mkdir_p([@events, @config])
  end

  def test_management_paths_are_outside_nginx_profile
    paths = NginxIsolation.paths(@tmp, @events, '/usr/sbin/angie').to_h
    assert_equal Isolation::READ, paths.fetch(@config)
    assert_equal Isolation::READ_FILE | Isolation::EXEC, paths.fetch('/usr/sbin/angie')
    refute paths.key?('/usr/sbin/nginx')
    refute paths.key?('/etc/ssl/private')
    if File.file?('/etc/ssl/certs/ca-certificates.crt')
      assert_equal Isolation::READ, paths.fetch('/etc/ssl/certs/ca-certificates.crt')
    end
    assert_equal Isolation::READ, paths.fetch(Certificates.live_directory)
    assert_equal Isolation::READ, paths.fetch(File.join(@tmp, 'acme/.well-known/acme-challenge'))
    assert_equal [@events, @runtime].sort, paths.select { |path, mask|
      path.start_with?(@tmp) && (mask & Isolation::WRITE).positive?
    }.keys.sort
    assert_equal [@runtime], paths.select { |_, rights| (rights & NginxIsolation::MAKE_SOCK).positive? }.keys
    %w[master.key gate.sqlite certificates/ca.json certificates/account-private.json backups logs providers run].each do |name|
      file = File.join(@tmp, name)
      refute paths.keys.any? { |dir| file == dir || file.start_with?("#{dir}/") }, name
    end
    refute paths.key?('/tmp')
    refute paths.key?('/app')
  end

  def test_symlinked_runtime_and_input_directories_do_not_widen_policy
    Dir.rmdir(@runtime)
    File.symlink(@tmp, @runtime)
    assert_raises(RuntimeError) { RuntimeDirectory.prepare_nginx(@tmp) }
    assert_raises(RuntimeError) { NginxIsolation.paths(@tmp, @events, '/usr/sbin/angie') }
    File.unlink(@runtime)
    RuntimeDirectory.prepare_nginx(@tmp)
    Dir.rmdir(@config)
    File.symlink(@tmp, @config)
    assert_raises(RuntimeError) { NginxIsolation.paths(@tmp, @events, '/usr/sbin/angie') }
  end

  def test_nginx_config_check_uses_real_profile_when_available
    return unless Isolation.kernel_abi >= 3
    return unless system('angie', '-v', out: File::NULL, err: File::NULL)
    config = File.join(@config, 'check.conf')
    private_file = File.join(@tmp, 'private.conf')
    File.write(private_file, "# syntactically valid but outside the profile\n")
    pem, key = Certificates.paths(nil)
    text = <<~NGINX
      #{'user root root;' if Process.euid.zero? && ENV['YSNP_CONTAINER'] == '1'}
      pid #{@runtime}/nginx.pid;
      error_log stderr warn;
      events {}
      http {
        access_log #{@events}/access.log;
        #{RuntimeDirectory::BUFFER_PATHS.map { |name, path| "#{name}_temp_path #{@events}/#{path};" }.join("\n")}
        server {
          listen unix:#{@runtime}/status.sock ssl;
          ssl_certificate #{pem};
          ssl_certificate_key #{key};
          location / {
            proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
            proxy_ssl_verify on;
            proxy_http_version 3;
            proxy_pass https://127.0.0.1:19082;
          }
        }
      }
    NGINX
    command = Isolation.stub(:available?, true) do
      RuntimeDirectory.stub(:events, @events) { NginxIsolation.command(@tmp) }
    end
    check = -> { Open3.capture2e(*command, '-t', '-p', "#{@config}/", '-e', 'stderr', '-c', config, unsetenv_others: true) }
    File.write(config, text)
    report, status = check.call
    assert status.success?, report
    # The Angie's certificate directory may be read, never used for writes.
    forbidden = File.join(Certificates.live_directory, 'forbidden.log')
    File.write(config, "error_log #{forbidden} warn;\n" + text)
    report, status = check.call
    refute status.success?, report
    refute File.exist?(forbidden)
    assert_includes report, 'Permission denied'
    File.write(config, text + "include #{private_file};\n")
    report, status = check.call
    refute status.success?, report
    assert_includes report, 'Permission denied'
  end
end
