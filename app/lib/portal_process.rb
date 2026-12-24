# frozen_string_literal: true

require 'rbconfig'
require 'socket'
require_relative 'gem_paths'
require_relative 'isolation'
require_relative 'logbook'
require_relative 'portal_policy'

# The supervisor binds the socket before launching a fresh interpreter. Each
# fixed worker gets a dedicated private channel with one outstanding decision.
class PortalProcess
  attr_reader :pid

  def initialize(public_socket:)
    @mutex = Mutex.new
    @path = public_socket
    @port = ENV['NRG_PUBLIC_PORT']
    raise ArgumentError if ENV['YSNP_CONTAINER'] && @port
    launch
  end

  def recover(now: Process.clock_gettime(Process::CLOCK_MONOTONIC))
    return if alive? || (@retry_at && now < @retry_at)
    @mutex.synchronize do
      return if alive?
      repeated = @last_attempt && now - @last_attempt < 120
      @delay = repeated ? [@delay * 2, 60].min : 5
      @last_attempt = now
      @retry_at = now + @delay
      stop
      launch
      @pid
    end
  rescue StandardError => e
    Logbook.management "Ruby-Public restart failed (#{e.class}). Retrying after a delay."
    nil
  end

  def listener
    return TCPServer.new('127.0.0.1', Integer(@port)) if @port
    File.unlink(@path) if File.socket?(@path)
    server = UNIXServer.new(@path)
    File.chmod(0o600, @path)
    server
  end

  def launch
    server = listener
    input, @send = IO.pipe
    @receive, output = IO.pipe
    @send.timeout = @receive.timeout = 15
    pairs = Array.new(PortalProtocol::WORKERS) { UNIXSocket.pair }
    env = {'LANG'=>'C.UTF-8', 'YSNP_PORTAL_WORKERS'=>PortalProtocol::WORKERS.to_s}
    if !ENV['YSNP_CONTAINER']
      env.merge!(ENV.to_h.slice('RUBYLIB', 'LD_LIBRARY_PATH'))
    elsif RbConfig.ruby.start_with?('/opt/ysnp/ruby')
      env['LD_LIBRARY_PATH'] = File.expand_path('../lib', File.dirname(RbConfig.ruby))
    end
    args = [RbConfig.ruby, '--disable=all']
    %w[fiddle json].each { |gem| GemPaths.child(gem).each { |dir| args.push('-I', dir) } }
    args << File.expand_path('../bin/portal', __dir__)
    args << '--landlock' if Isolation.available?
    args << '--emulated-smoke' if ARGV == ['--emulated-smoke'] && RUBY_PLATFORM.start_with?('aarch64')
    fds = {3=>server}
    pairs.each_with_index { |(_, child), i| fds[i+4] = child }
    @pid = Process.spawn(env, *args, fds.merge(unsetenv_others:true, close_others:true,
                        rlimit_stack:[1_048_576, 1_048_576],
                        in:input, out:output, err:File::NULL, chdir:'/'))
    @wait = Process.detach(@pid)
    output.close
    pairs.each { |_, child| child.close }
    response = @receive.gets(16)
    expected = Isolation.available? ? '1' : '0'
    raise 'Portal startup failed' unless response&.match?(/\Aready #{expected} [01]\n\z/)
    Isolation.report(:public, Isolation.available?)
    Isolation.report(:seccomp, response.end_with?("1\n"))
    @send.timeout = @receive.timeout = 3
    @channels = pairs.map(&:first)
    @threads = @channels.map { |io| Thread.new { decisions(io) } }
    Logbook.event('ruby_public', "Portal ready · PID #{@pid}")
  rescue StandardError
    pairs&.each { |parent, child| parent.close; child.close }
    stop
    raise
  ensure
    input&.close
    output&.close
    server&.close
  end

  def decisions(io)
    Thread.current.name = 'portal-policy'
    io.sync = true
    loop do
      data = PortalProtocol.read(io, PortalProtocol::REQUEST_LIMIT)
      result = PortalPolicy.new.call(data)
      PortalProtocol.write(io, result, PortalProtocol::RESPONSE_LIMIT)
    end
  rescue IOError, SystemCallError, JSON::ParserError
    # Closing one channel invalidates that child. No retries of submissions.
    nil
  ensure
    io.close
  end

  private :launch, :decisions, :listener

  def alive? = @wait&.alive? && !@receive.closed? && @threads&.all?(&:alive?)

  def stop
    Isolation.report(:public, nil)
    Isolation.report(:seccomp, nil)
    @send&.close
    @receive&.close
    @channels&.each(&:close)
    @threads&.each { |thread| thread.join(0.1) }
    if @wait && !@wait.join(1)
      Process.kill('KILL', @pid)
      @wait.join
    end
    File.unlink(@path) if !@port && File.socket?(@path)
  rescue Errno::ESRCH, Errno::ENOENT
    nil
  end

  def healthy?
    @mutex.synchronize do
      return false unless alive?
      @send.write("health\n")
      @receive.read(1) == '1'
    end
  rescue IOError, SystemCallError
    false
  end
end
