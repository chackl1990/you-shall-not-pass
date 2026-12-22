# frozen_string_literal: true

require 'fileutils'
require 'rbconfig'
require_relative 'runtime_directory'

# The service process owns the master even across exec. Never signal a PID
# from a saved volume during startup, or pass descriptors to the portal.
class NginxService
  attr_reader :pid

  def initialize
    @data = File.expand_path(ENV.fetch('DATA', '/data'))
    @dir = File.join(@data, 'nginx')
    @config = File.join(@dir, 'nginx.conf')
    FileUtils.mkdir_p(@data)
    path = File.join(@data, '.offline.lock')
    fd = ENV.delete('YSNP_LOCK_FD')
    @lock = fd ? File.for_fd(Integer(fd), 'r+') : File.open(path, File::RDWR | File::CREAT | File::NOFOLLOW, 0o600)
    abort 'Data directory busy' unless File.identical?(@lock, path) && @lock.flock(File::LOCK_EX | File::LOCK_NB)
    @lock.close_on_exec = true
    if (pid = ENV.delete('YSNP_MASTER_PID'))
      @pid = Integer(pid)
      abort 'Nginx exited during startup' unless @pid.positive? && alive?
      @reader = IO.for_fd(Integer(ENV.delete('YSNP_ERROR_FD')), 'r')
      @reader.close_on_exec = true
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
    config = File.read(@config)
    root = RuntimeDirectory.events
    return unless RuntimeDirectory.managed_buffers?(config, root) &&
                  config.include?("access_log #{root}/access.log safe") &&
                  config.include?("pid #{@dir}/nginx.pid;")
    # Stale sockets may remain in /data after an unclean container stop.
    [*Dir.glob("#{@dir}/tls-*.sock"), "#{@dir}/status.sock", "#{@data}/run/app.sock"].each do |socket|
      File.unlink(socket) if File.socket?(socket)
    end
    unless system('nginx', '-t', '-e', 'stderr', '-p', "#{@dir}/", '-c', @config, out: File::NULL, err: File::NULL)
      warn 'Saved NGINX configuration unavailable. Waiting for configuration generation.'
      return
    end
    launch
    puts "NGINX: starting saved configuration (PID #{@pid})"
  end

  def launch
    @reader, writer = IO.pipe
    @pid = spawn('nginx', '-e', 'stderr', '-p', "#{@dir}/", '-c', 'nginx.conf', '-g', 'daemon off;', err: writer)
  ensure
    writer&.close
  end

  def capture_errors
    reader = @reader
    @errors = Thread.new { Logbook.consume(reader) }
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
    @reader&.close
  end

  def handoff(env, *command)
    env['YSNP_LOCK_FD'] = @lock.fileno.to_s
    options = {unsetenv_others: true, close_others: true, @lock.fileno => @lock}
    if @pid
      env['YSNP_MASTER_PID'] = @pid.to_s
      env['YSNP_ERROR_FD'] = @reader.fileno.to_s
      options[@reader.fileno] = @reader
    end
    exec(env, *command, options)
  end

  def ready?
    60.times do
      return false unless alive?
      return true if File.read("#{@dir}/nginx.pid").strip == @pid.to_s && NginxStatus.read
      sleep 0.05
    rescue Errno::ENOENT
      sleep 0.05
    end
    false
  end

  # Validate the selected binary/module pair before relinquishing listeners.
  # Keep the same error reader and monitoring process across Ruby restarts,
  # but attach both to the new master when NGINX itself is replaced.
  def restart_nginx(monitor)
    Proxy::MUTEX.synchronize do
      activate = RuntimePatch.prepared?('nginx')
      if activate
        stage = "#{RuntimePatch::ROOT}/nginx.next"
        candidate = "#{@dir}/restart.conf"
        module_name = 'ngx_http_headers_more_filter_module.so'
        config = File.read(@config).sub(/^\s*load_module [^;]*ngx_http_headers_more_filter_module\.so;/,
                                        "load_module #{stage}/#{module_name};")
        File.write(candidate, config, perm: 0o600)
        Proxy.validate(candidate, binary: "#{stage}/bin/nginx")
        RuntimePatch.activate_nginx
        File.write(candidate, config.sub("#{stage}/#{module_name}", ENV.fetch('NGINX_HEADERS_MODULE')))
        File.rename(candidate, @config)
      else
        Proxy.validate(@config)
      end
      monitor.pid = nil
      stop
      launch
      capture_errors
      raise 'NGINX did not return after restart' unless ready?
      FileUtils.rm_f("#{RuntimePatch::ROOT}/nginx.trial") if activate
      monitor.pid = @pid
    ensure
      FileUtils.rm_f(candidate) if candidate
    end
    Maintenance.finished('NGINX restarted.')
  rescue Proxy::ConfigError
    Maintenance.finished('NGINX validation failed. The current master is still running.')
  end

  def restart_ruby
    env = Bundler.unbundled_env
    # Keep the active NGINX patch and the local development runtime.
    env.merge!(ENV.to_h.slice('NGINX_HEADERS_MODULE', 'BUNDLE_GEMFILE', 'GEM_HOME'))
    env.merge!(ENV.to_h.slice('RUBYLIB')) unless ENV['YSNP_CONTAINER']
    if File.executable?("#{RuntimePatch::ROOT}/nginx/bin/nginx")
      env['PATH'] = "#{RuntimePatch::ROOT}/nginx/bin:#{env.fetch('PATH')}"
    end
    if RuntimePatch.prepared?('ruby')
      system('sh', 'bin/activate-runtime', 'ruby', exception: true)
    end
    ruby = "#{RuntimePatch::ROOT}/ruby/bin/ruby"
    ruby = RbConfig.ruby unless File.executable?(ruby)
    env['PATH'] = [File.dirname(ruby), *env.fetch('PATH').split(':')].uniq.join(':')
    env['YSNP_RUBY_RESTART'] = '1'
    handoff(env, ruby, 'bin/boot', *ARGV)
  end
end
