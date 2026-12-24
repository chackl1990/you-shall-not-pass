# frozen_string_literal: true

require_relative 'supervisor'
require_relative 'nginx_service'
require_relative 'update_job'

# Keep the offline lock and Angie master outside the web interpreter. The
# control loop sleeps in select until a child exits, a signal or a request.
class ServiceSupervisor
  def initialize(service)
    @service = service
  end

  def run(*command)
    @channel, child = UNIXSocket.pair(:SEQPACKET)
    root = RuntimeDirectory.events
    FileUtils.mkdir_p('/opt/ysnp', mode: 0o700) if ENV['YSNP_CONTAINER']
    @reader, writer = IO.pipe
    %w[CHLD TERM INT].each do |name|
      Signal.trap(name) do
        @stopping = true unless name == 'CHLD'
        writer.write_nonblock('.', exception: false)
      end
    end
    env = {'YSNP_CONTROL_FD'=>child.fileno.to_s, 'YSNP_EVENTS'=>root,
           'YSNP_REQUIRE_ISOLATION'=>Isolation.available? ? '1' : '0'}
    if ENV['YSNP_CONTAINER']
      @tmp = Dir.mktmpdir('management-', '/tmp')
      env['TMPDIR'] = @tmp
    end
    @manager = Process.spawn(env, *command, child=>child, close_others:true)
    child.close
    GC.start
    status = supervise
    return false if @failed || !status.success?
    cleanup_tmp
    if @restart && !@stopping
      # exec starts a new supervisor and manager with a fresh policy. Repeated
      # restarts must not stack Landlock restrictions on the same thread.
      require_relative 'update_files'
      require_relative 'runtime_patch'
      UpdateFiles.new.activate
      @service.restart_ruby
    end
    true
  ensure
    cancel_job
    shutdown if @manager
    @channel&.close
    child&.close
    %w[TERM INT CHLD].each { |name| Signal.trap(name, 'DEFAULT') }
    writer&.close
    @reader&.close
    cleanup_tmp
  end

  def cleanup_tmp
    return unless @tmp
    FileUtils.remove_entry_secure(@tmp)
    @tmp = nil
  end

  private

  def supervise
    loop do
      inputs = IO.select([@channel, @reader]).first
      if inputs.include?(@reader)
        @reader.read_nonblock(4096, exception:false)
        if @service.pid && !@service.alive?
          warn 'Angie exited unexpectedly'
          @failed = true
        end
        return shutdown if @stopping || @failed
      end
      next unless inputs.include?(@channel)
      packet = @channel.recv(Supervisor::MAX + 1)
      break if !packet || packet.empty?
      raise IOError unless packet.bytesize <= Supervisor::MAX
      dispatch(packet)
    end
    cancel_job
    wait_manager
  end

  def cancel_job
    return unless @job
    UpdateJob.cancel! if @job.alive?
    @job.join
    @job = nil
  end

  def wait_manager
    result = Process.wait2(@manager).last
    @manager = nil
    result
  end

  def shutdown
    begin
      Process.kill('TERM', @manager)
    rescue Errno::ESRCH
      # Child already exiting.
    end
    @channel.close
    cancel_job
    wait_manager
  end

  def dispatch(command)
    case command
    when 'nginx-state', 'nginx-start'
      if command == 'nginx-start'
        raise IOError if @service.pid
        @service.launch
      end
      if @service.pid
        reply("#{@service.pid} #{@service.isolated? ? 1 : 0}")
        @channel.send_io(@service.error_reader)
      else
        reply('stopped')
      end
    when 'nginx-stop'
      @service.stop
      reply('ok')
    when 'metrics-token'
      # Fixed operator-selected path, including rotation by atomic rename.
      reply(external_token)
    when 'restart-ruby'
      @restart = true
      reply('ok')
    when /\Aprocess-stats (\d{1,10}) (\d{1,10})\z/
      report_stats($1.to_i, $2.to_i)
    else
      # Keep serving termination and child-exit signals during a build.
      # The private client serializes requests. Never enqueue unbounded jobs.
      @job&.join
      @job = Thread.new do
        status = UpdateJob.run(command) { |isolated| reply(isolated ? 'profile-on' : 'profile-off') }
        if command == 'patch-nginx-activate' && status == 'ok'
          ENV['NGINX_HEADERS_MODULE'] = '/opt/ysnp/nginx/ngx_http_headers_more_filter_module.so'
        end
        reply(status)
      rescue IOError, SystemCallError
        # The manager closed its side during shutdown.
      end
    end
  end

  def reply(result)
    @channel.send(result, 0)
  end

  def external_token
    path = ENV.fetch('YSNP_METRICS_TOKEN_FILE', '/run/secrets/metrics_token')
    return '-' unless path.start_with?('/')
    File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
      return '-' unless file.stat.file?
      value = file.binmode.read(132).to_s.chomp
      /\A[A-Za-z0-9_-]{32,128}\z/.match?(value) ? value : '-'
    end
  rescue SystemCallError, IOError, ArgumentError
    '-'
  end

  # Send only the counters needed for the dashboard. Never grant the web
  # process read access to arbitrary /proc entries, environ or command lines.
  def report_stats(public_pid, relay_pid)
    pids = { @manager => Process.pid }
    [public_pid, relay_pid].each { |id| pids[id] = @manager if id.positive? }
    if (master = @service.pid)
      pids[master] = Process.pid
      begin
        children = File.read("/proc/#{master}/task/#{master}/children", 8192)
        children.to_s.split.first(128).each { |id| pids[id.to_i] = master }
      rescue SystemCallError
        # A concurrent worker exit is normal.
      end
    end
    lines = pids.filter_map do |id, parent|
      info = File.read("/proc/#{id}/stat", 8192).rpartition(') ').last.split
      next unless info.length >= 22 && info[1].to_i == parent
      [id, parent, info[11], info[12], info[19], info[21]].join(',')
    rescue SystemCallError
      nil
    end
    reply(lines.empty? ? '-' : lines.join(';'))
  end
end
