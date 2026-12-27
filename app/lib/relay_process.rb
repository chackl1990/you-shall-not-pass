# frozen_string_literal: true

require_relative 'gem_paths'
require_relative 'isolation'
require 'socket'
require 'rbconfig'
require 'json'
require_relative 'stream_stats'

# Management owns policy and credentials. Only listener routes, a timing
# interval and individual authorization results cross the private socket.
class RelayProcess
  attr_reader :stats

  def initialize(&decision)
    @stats = StreamStats.new
    @decision = decision
  end

  def stop
    @stopping = true
    Store.wake_relay
  end

  def run
    delay = 1
    until @stopping
      begin
        revision = Store.stream_revision
        if records.empty?
          Store.wait_for_streams(revision) unless @stopping
          next
        end
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        serve
        delay = 1
      rescue StandardError => e
        break if @stopping
        delay = 1 if started && Process.clock_gettime(Process::CLOCK_MONOTONIC) - started > 60
        Logbook.event('ruby_relay', "Relay unavailable (#{e.class}). Retrying in #{delay}s.")
        sleep delay
        delay = [delay * 2, 30].min
      end
    end
  end

  private

  def records
    Store.all('streams').select { |row| row.fetch('enabled', true) }
  end

  def configuration(previous = nil)
    return if @stopping
    revision, paused = Store.stream_control.snapshot
    # A permission-only notification can reuse the child's exact route set.
    return [revision] if previous && previous == @sent && previous.first == revision.first

    rows, settings = Store.db.transaction { [records, Store.settings] }
    return if rows.empty? && paused.empty?
    rows.reject! { |row| paused.include?(row['id']) }
    Proxy.validate_streams(rows)
    @listeners = rows.to_h { |row| [row.fetch('id'), row] }
    routes = rows.map do |row|
      route = {'id'=>row.fetch('id'), 'tcp'=>!!row['tcp'], 'udp'=>!!row['udp'], 'stream_tls'=>!!row['stream_tls']}
      route['target'] = Proxy.host(row['target'])
      route['incoming_port'] = Proxy.port(row['incoming_port'])
      route['port'] = Proxy.port(row['port'])
      route['connection_limit'] = row.fetch('connection_limit', 112)
      route['client_connection_limit'] = row.fetch('client_connection_limit', 32)
      route['tls_socket'] = Proxy.stream_socket(row) if row['stream_tls']
      route
    end
    [revision, Access.stream_check_interval(settings), settings.fetch('monitoring_enabled', true), routes]
  end

  def authorize(revision, id, ip, protocol = nil)
    return unless revision && revision == @sent && revision == Store.stream_revision && !@stopping
    row = @listeners[id]
    return [revision, false] unless row
    # The first restricted admission can upgrade this WAL read transaction.
    # A concurrent write fails closed rather than blocking a route pause.
    allowed = Store.db.transaction do
      @decision.arity == 2 ? @decision.call(id, ip) : @decision.call(id, ip, protocol)
    end
    allowed = false unless allowed == true || (allowed.is_a?(String) && /\A[0-9a-f]{32}\z/.match?(allowed))
    # The policy read may have overlapped a commit or a pause request.
    [revision, allowed] if !@stopping && revision == Store.stream_revision
  end

  def launch(child, wake)
    env = {'LANG'=>'C.UTF-8', 'NRG_IPV6'=>ENV['NRG_IPV6']}
    if !ENV['YSNP_CONTAINER']
      env.merge!(ENV.to_h.slice('RUBYLIB', 'LD_LIBRARY_PATH'))
    elsif RbConfig.ruby.start_with?('/opt/ysnp/ruby')
      env['LD_LIBRARY_PATH'] = File.expand_path('../lib', File.dirname(RbConfig.ruby))
    end
    args = [RbConfig.ruby, '--disable=all']
    GemPaths.child('json').each { |dir| args.push('-I', dir) }
    args << File.expand_path('../bin/relay', __dir__)
    args << '--landlock' if Isolation.available?
    Process.spawn(env, *args, unsetenv_others: true, close_others: true,
                  in: wake, 3 => child, out: File::NULL, chdir: '/')
  end

  def serve
    socket, child = UNIXSocket.pair
    wake, notify = IO.pipe
    Store.stream_control.notification = notify
    return if @stopping
    @stats.pid = pid = launch(child, wake)
    Logbook.event('ruby_relay', "Relay started · PID #{pid}")
    child.close
    wake.close
    socket.sync = true
    loop do
      line = socket.gets(4096)
      raise EOFError unless line&.end_with?("\n")
      op, *args = JSON.parse(line)
      case op
      when 'isolation'
        raise IOError unless args == [Isolation.available?]
        Isolation.report(:relay, args.first)
      when 'config'
        config = configuration(args.first)
        @sent = config&.first
        socket.puts(JSON.generate(config))
        return unless config
      when 'applied'
        Store.stream_control.applied(@sent) if @sent && args.first == @sent
      when 'allow'
        socket.puts(JSON.generate(authorize(*args)))
      when 'open'
        fd, id, ip, generation, protocol, port, opened = args
        # The isolated relay only publishes actual, authenticated flows.
        Store.stream_control.connection_open(fd, id, ip, generation, protocol, port, opened)
      when 'close'
        Store.stream_control.connection_close(args.first)
      when 'stats'
        args.first.each do |protocol, row|
          StreamStats::EMPTY.each_key { |field| @stats.change(protocol, field, row.fetch(field.to_s)) }
        end
      when 'access'
        id, ip, method, status = args
        row = @listeners.fetch(id)
        next unless RamEvents.active? && RamEvents.global? && RamEvents.details?(row)
        RamEvents.push('scope'=>"streams:#{id}", 'ip'=>ip, 'at'=>Time.now.to_i,
                       'method'=>method, 'status'=>status, 'bytes'=>0)
      else
        raise IOError
      end
    end
  ensure
    @sent = nil
    [socket, child, notify, wake].compact.each(&:close)
    @listeners = nil
    Isolation.report(:relay, nil)
    @stats.disconnect
    Store.stream_control.clear_connections
    if pid
      begin
        Process.kill('KILL', pid)
      rescue Errno::ESRCH
        # Already exited.
      end
      Process.wait(pid)
    end
    Store.stream_control.notification = nil
    Logbook.event('ruby_relay', "Relay stopped · PID #{pid}") if pid
  end
end
