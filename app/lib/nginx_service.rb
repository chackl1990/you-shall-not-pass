# frozen_string_literal: true

require_relative 'gem_paths'
require 'fileutils'
require 'io/nonblock'
require 'rbconfig'
require_relative 'runtime_directory'
require_relative 'nginx_isolation'

# The service process owns the master even across exec. Never signal a PID
# from a saved volume during startup, or pass descriptors to the portal.
class NginxService
  attr_reader :pid
  def error_reader = @reader

  def initialize
    @data = File.expand_path(ENV.fetch('DATA', '/data'))
    @dir = File.join(@data, 'nginx')
    @runtime = RuntimeDirectory.nginx(@data)
    @config = File.join(@dir, 'nginx.conf')
    FileUtils.mkdir_p(@data)
    path = File.join(@data, '.offline.lock')
    fd = ENV.delete('YSNP_LOCK_FD')
    @lock = fd ? File.for_fd(Integer(fd), 'r+') : File.open(path, File::RDWR | File::CREAT | File::NOFOLLOW, 0o600)
    abort 'Data directory busy' unless File.identical?(@lock, path) && @lock.flock(File::LOCK_EX | File::LOCK_NB)
    @lock.close_on_exec = true
    if (pid = ENV.delete('YSNP_MASTER_PID'))
      @pid = Integer(pid)
      abort 'Angie exited during startup' unless @pid.positive? && alive?
      @reader = IO.for_fd(Integer(ENV.delete('YSNP_ERROR_FD')), 'r')
      @reader.close_on_exec = true
      # A Ruby-only upgrade can inherit an older, unrestricted master.
      # Never adopt it as an isolated service based on the new boot probe.
      inherited = ENV.delete('YSNP_NGINX_ISOLATED')
      if %w[1 0].include?(inherited) && File.file?("#{@runtime}/nginx.pid")
        @isolated = inherited == '1'
        Isolation.report(:nginx, @isolated)
      else
        stop
      end
    end
    at_exit do
      stop
      @lock.close
    end
  end

  def warm_start
    # Restore needs Bundler and SQLite. Never serve old routes while it waits.
    restore = File.join(@data, '.ysnp-restore')
    return if File.exist?(restore) || File.symlink?(restore)
    return unless File.file?(@config) && !File.symlink?(@config)
    # A saved configuration must use live checks until management validates it.
    Dir.glob('acl-*', base: @dir).grep(/\Aacl-[a-f0-9]{24}\z/).each { |name| File.unlink(File.join(@dir, name)) }
    config = File.read(@config)
    root = RuntimeDirectory.events
    return unless RuntimeDirectory.managed_buffers?(config, root) && RuntimeDirectory.managed_logs?(config, root, @runtime)
    RuntimeDirectory.prepare_nginx(@data)
    # Stale sockets may remain in /data after an unclean container stop.
    sockets = %w[app management public checks].map { |name| "#{@data}/run/#{name}.sock" }
    [*Dir.glob("#{@runtime}/tls-*.sock"), "#{@runtime}/status.sock", *sockets].each do |socket|
      File.unlink(socket) if File.socket?(socket)
    end
    unless system(*NginxIsolation.command(@data), '-t', '-e', 'stderr', '-p', "#{@dir}/", '-c', @config,
                  unsetenv_others: true, out: File::NULL, err: File::NULL)
      warn 'Saved Angie configuration unavailable. Waiting for configuration generation.'
      return
    end
    launch
    puts "Angie: starting saved configuration (PID #{@pid})"
  end

  def launch
    @reader, writer = IO.pipe
    reader, confirm = IO.pipe
    cmd = NginxIsolation.command(@data, confirmation: confirm)
    @pid = spawn(*cmd, '-e', 'stderr', '-p', "#{@dir}/", '-c', 'nginx.conf', '-g', 'daemon off;',
                 confirm => confirm, err: writer, unsetenv_others: true)
    confirm.close
    # Both spawn and the launcher's exec make stderr blocking. Wait for
    # close-on-exec before setting O_NONBLOCK on the shared description.
    state = reader.read(2)
    writer.nonblock = true
    raise 'Angie isolation launch failed' unless state == cmd.first.fetch('YSNP_REQUIRE_ISOLATION')
    @isolated = state == '1'
    Isolation.report(:nginx, @isolated)
  ensure
    reader&.close
    confirm&.close
    writer&.close
  end

  def isolated? = !!@isolated

  def capture_errors
    return if @errors&.alive? || !@reader || @reader.closed?
    # One bounded read drains the Linux pipe on resume. Never loop while
    # a writer is active, and do not depend on IO#nread (removed in Ruby 4).
    @reader.read_nonblock(1024 * 1024, exception: false) if @paused
    @paused = false
    @capture = @reader.dup
    @errors = Thread.new(@capture) do |reader|
      Logbook.consume(reader)
    rescue IOError
      raise unless @paused
    end
  end

  def pause_errors
    # Interrupt the blocking gets on its duplicate. Keep the original open
    # for the master's lifetime and pass only that descriptor across exec.
    @paused = true
    @capture&.close
    @errors&.join
    @capture = @errors = nil
  end

  def alive?
    return false unless @pid
    return true unless Process.waitpid(@pid, Process::WNOHANG)
    @pid = nil
    false
  end

  def stop
    if alive?
      Process.kill('TERM', @pid)
      Process.waitpid(@pid)
      @pid = nil
    end
    @errors&.join(2)
    pause_errors
    @reader&.close
  end

  def handoff(env, *command)
    env['YSNP_LOCK_FD'] = @lock.fileno.to_s
    options = {unsetenv_others: true, close_others: true, @lock.fileno => @lock}
    if @pid
      env['YSNP_MASTER_PID'] = @pid.to_s
      env['YSNP_ERROR_FD'] = @reader.fileno.to_s
      env['YSNP_NGINX_ISOLATED'] = isolated? ? '1' : '0'
      options[@reader.fileno] = @reader
    end
    exec(env, *command, options)
  end

  def ready?
    60.times do
      return false unless alive?
      return true if File.read("#{@runtime}/nginx.pid").strip == @pid.to_s && NginxStatus.read
      sleep 0.05
    rescue Errno::ENOENT
      sleep 0.05
    end
    false
  end

  # Validate the selected binary/module pair before relinquishing listeners.
  # Keep the same error reader and monitoring process across Ruby restarts,
  # but attach both to the new master when Angie itself is replaced.
  def restart_nginx(monitor)
    Proxy::MUTEX.synchronize do
      activate = RuntimePatch.prepared?('nginx')
      if activate
        stage = "#{RuntimePatch::ROOT}/nginx.next"
        candidate = "#{@dir}/restart.conf"
        module_name = 'ngx_http_headers_more_filter_module.so'
        config = File.read(@config)
        unless config.sub!(/^[ \t]*load_module [^;\n]*ngx_http_headers_more_filter_module\.so;/,
                           "load_module #{stage}/#{module_name};")
          raise Proxy::ConfigError, 'Missing Angie headers-more module'
        end
        File.write(candidate, config, perm: 0o600)
        Proxy.validate(candidate, binary: "#{stage}/bin/angie")
        RuntimePatch.activate_nginx
        File.write(candidate, config.sub("#{stage}/#{module_name}", ENV.fetch('NGINX_HEADERS_MODULE')))
        File.rename(candidate, @config)
      else
        Proxy.validate(@config)
      end
      monitor&.pid = nil
      stop
      launch
      capture_errors if monitor
      raise 'Angie did not return after restart' unless ready?
      RuntimePatch.confirm_nginx if activate
      monitor&.pid = @pid
    ensure
      FileUtils.rm_f(candidate) if candidate
    end
    Maintenance.finished('Angie restarted.')
  rescue Proxy::ConfigError
    Maintenance.finished('Angie validation failed. The current master is still running.')
  end

  def restart_ruby
    env = GemPaths.subprocess_env
    # Keep the active Angie patch and the local development runtime.
    env.merge!(ENV.to_h.slice('YSNP_BOOT_POLICY', 'NGINX_HEADERS_MODULE', 'BUNDLE_GEMFILE', 'GEM_HOME'))
    env.merge!(ENV.to_h.slice('RUBYLIB')) unless ENV['YSNP_CONTAINER']
    if File.executable?("#{RuntimePatch::ROOT}/nginx/bin/angie")
      env['PATH'] = "#{RuntimePatch::ROOT}/nginx/bin:#{env.fetch('PATH')}"
    end
    if RuntimePatch.prepared?('ruby')
      system('sh', 'bin/activate-runtime', 'ruby', exception: true)
    end
    ruby = "#{RuntimePatch::ROOT}/ruby/bin/ruby"
    if File.executable?(ruby)
      env['LD_LIBRARY_PATH'] = "#{RuntimePatch::ROOT}/ruby/lib"
    else
      ruby = RbConfig.ruby
    end
    env['PATH'] = [File.dirname(ruby), *env.fetch('PATH').split(':')].uniq.join(':')
    if File.file?('bin/supervise')
      handoff(env, '/bin/sh', 'bin/supervise', ruby, *ARGV)
    else
      # An explicitly selected older release can predate the small launcher.
      handoff(env, ruby, 'bin/boot', *ARGV)
    end
  end
end
