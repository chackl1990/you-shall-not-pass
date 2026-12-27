# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/certificates'
require_relative '../lib/angie_service'
require_relative '../lib/angie_status'
require_relative '../lib/maintenance'
require 'timeout'

class AngieServiceTest < GateTest
  def setup
    super
    @old_data, ENV['DATA'] = ENV['DATA'], @tmp
    @service = AngieService.new
    @root = File.join(@tmp, 'ysnp-test')
    FileUtils.mkdir_p([Proxy.directory, @root])
    @config = File.join(Proxy.directory, 'nginx.conf')
  end

  def teardown
    @service.stop
    ENV['DATA'] = @old_data
    super
  end

  def test_pause_interrupts_only_the_consumer_and_resume_discards_stale_lines
    writer = nil
    fake = lambda do |env, *_, err:, **options|
      err.nonblock = false # As on spawn with stderr redirection.
      writer = err.dup
      options.keys.grep(IO).first.syswrite(env.fetch('YSNP_REQUIRE_ISOLATION'))
      nil
    end
    @service.stub(:spawn, fake) { @service.launch }
    assert writer.nonblock?
    lines = Queue.new
    consume = ->(io) { io.each_line { |line| lines << line.chomp } }
    Timeout.timeout(5) do
      Logbook.stub(:consume, consume) do
        3.times do |index|
          reader = @service.capture_errors
          @service.capture_errors
          writer.puts("active #{index}")
          assert_equal "active #{index}", lines.pop
          2.times { @service.pause_errors }
          refute reader.alive?
          writer.puts('stale')
        end
      end
    end
    assert_empty lines
  ensure
    writer&.close
  end

  def disabled_config
    <<~ANGIE
      #{'user root root;' if Process.euid.zero? && ENV['YSNP_CONTAINER'] == '1'}
      worker_processes 1;
      pid #{Proxy.runtime}/nginx.pid;
      error_log stderr emerg;
      events {}
      http {
        error_log /dev/null emerg;
        access_log off;
        #{RuntimeDirectory::BUFFER_PATHS.map { |key, path| "#{key}_temp_path #{@root}/#{path};" }.join("\n")}
      }
    ANGIE
  end

  def accepts_warm_start?(config)
    launched = false
    File.write(@config, config)
    RuntimeDirectory.stub(:events, @root) do
      @service.stub(:system, true) do
        @service.stub(:launch, -> { launched = true }) { capture_io { @service.warm_start } }
      end
    end
    launched
  end

  def test_warm_start_requires_managed_http_logging_even_with_private_status_server
    active, disabled = RamEvents.stub(:root, @root) do
      [true, false].map do |enabled|
        Store.save('settings', Store.settings.merge('monitoring_enabled' => enabled))
        Proxy.preview
      end
    end
    filtered = RuntimeDirectory::TLS_FILTERED_LOG.join(' ') + ';'
    sni = RuntimeDirectory::TLS_SNI_LOG.join(' ') + ';'
    assert_includes active, sni
    refute_includes disabled, sni
    refute accepts_warm_start?(active.sub(sni, 'error_log stderr debug;'))
    assert_equal 1, active.scan(filtered).size
    refute_includes disabled, filtered
    refute accepts_warm_start?(active.sub(filtered, 'error_log /data/leak info;'))
    refute accepts_warm_start?(active.sub(filtered, 'error_log stderr info "filter=message:other";'))
    assert accepts_warm_start?(active.sub(filtered, 'error_log stderr info;'))
    refute accepts_warm_start?(active.sub('http {', 'http { acme_client local https://ca.test/directory;'))
    assert accepts_warm_start?(active)
    assert accepts_warm_start?(disabled)
    refute accepts_warm_start?(active.sub("#{Proxy.runtime}/nginx.pid", "#{Proxy.directory}/nginx.pid"))
    refute accepts_warm_start?(disabled.sub('access_log off;', '# access_log off;'))
    refute accepts_warm_start?(active.sub("#{@root}/access.log", '/data/access.log'))
    refute accepts_warm_start?(disabled.sub('server {', 'server { access_log /data/leak;'))
    refute accepts_warm_start?(disabled.sub('server {', 'server { include /data/custom.conf;'))
    refute accepts_warm_start?(disabled.sub('/dev/null', '/data/errors'))
    refute accepts_warm_start?(disabled.sub("#{@root}/proxy", '/data/proxy'))
  end

  def test_disabled_monitoring_rejects_log_overrides_before_validation
    settings = Store.settings.merge('monitoring_enabled'=>false)
    ['error_log /tmp/extra.log;', 'include /tmp/custom.conf;', 'server { error_log /tmp/override; }'].each do |raw|
      Store.save('settings', settings.merge('advanced_http'=>raw))
      assert_raises(Proxy::ConfigError) { Proxy.preview }
    end
    Store.save('settings', settings.merge('advanced_http'=>'# error_log /tmp/disabled;'))
    assert_includes Proxy.preview, 'access_log off;'
  end

  def test_invalid_staged_angie_pair_never_replaces_the_master
    mod = 'ngx_http_headers_more_filter_module.so'
    stage = "#{RuntimePatch::ROOT}/nginx.next"
    original = "load_module /usr/lib/angie/modules/#{mod};\n" + disabled_config
    File.write(@config, original)
    check = lambda do |path, binary:|
      assert_equal "#{stage}/bin/angie", binary
      assert_equal "load_module #{stage}/#{mod};\n" + disabled_config, File.read(path)
      raise Proxy::ConfigError, 'Incompatible module'
    end
    messages = []
    RuntimePatch.stub(:prepared?, true) do
      RuntimePatch.stub(:activate_angie, -> { flunk 'Activated invalid runtime' }) do
        Proxy.stub(:validate, check) do
          Maintenance.stub(:finished, ->(message) { messages << message }) do
            @service.stub(:stop, -> { flunk 'Stopped the running master' }) { @service.restart_angie(nil) }
          end
        end
      end
    end
    assert_equal ['Angie validation failed. The current master is still running.'], messages
    assert_equal original, File.read(@config)
    refute File.exist?(File.join(Proxy.directory, 'restart.conf'))
  end

  def test_real_master_keeps_nonblocking_stderr_across_restart_without_a_monitor
    skip 'Linux Angie required' unless File.directory?('/proc/self/fdinfo') && system('angie', '-v', out: File::NULL, err: File::NULL)
    File.write(@config, disabled_config)
    enforce = Isolation.kernel_abi >= 3
    Isolation.stub(:available?, enforce) do
      RuntimeDirectory.stub(:events, @root) do
        capture_io { @service.warm_start }
        assert_equal enforce, @service.isolated?
        check_restart(enforce)
      end
    end
  end

  def check_restart(enforce)
    AngieStatus.stub(:read, true) do
      assert @service.ready?
      before = @service.pid
      RuntimePatch.stub(:prepared?, false) do
        Maintenance.stub(:finished, true) { @service.restart_angie(nil) }
      end
      refute_equal before, @service.pid
      assert_equal enforce, @service.isolated?
      refute @service.instance_variable_get(:@errors)
      flags = File.read("/proc/#{@service.pid}/fdinfo/2")[/^flags:\s+(\d+)/, 1]
      assert_operator Integer(flags, 8) & File::NONBLOCK, :>, 0
    end
  end
end
