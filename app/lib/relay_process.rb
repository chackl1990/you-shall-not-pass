# frozen_string_literal: true

require_relative 'gem_paths'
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

  def configuration
    rows = records
    return if @stopping || rows.empty?
    Proxy.validate_streams(rows)
    @listeners = rows.to_h { |row| [row.fetch('id'), row] }
    routes = rows.map do |row|
      route = row.slice('id', 'tcp', 'udp', 'stream_tls')
      route['target'] = Proxy.host(row['target'])
      route['incoming_port'] = Proxy.port(row['incoming_port'])
      route['port'] = Proxy.port(row['port'])
      route['tls_socket'] = Proxy.stream_socket(row) if row['stream_tls']
      route
    end
    [Access.stream_check_interval(Store.settings), Store.monitoring?, routes]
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
    Process.spawn(env, *args, unsetenv_others: true, close_others: true,
                  in: wake, 3 => child, out: File::NULL, chdir: '/')
  end

  def serve
    socket, child = UNIXSocket.pair
    wake, notify = IO.pipe
    Store.relay_notification = notify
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
      when 'config'
        config = configuration
        socket.puts(JSON.generate(config))
        return unless config
      when 'allow'
        id, ip = args
        allowed = !@stopping && @listeners.key?(id) && @decision.call(id, ip) == true
        socket.puts(allowed ? '1' : '0')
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
    Store.relay_notification = nil
    [socket, child, notify, wake].compact.each(&:close)
    @listeners = nil
    @stats.disconnect
    if pid
      begin
        Process.kill('KILL', pid)
      rescue Errno::ESRCH
        # Already exited.
      end
      Process.wait(pid)
      Logbook.event('ruby_relay', "Relay stopped · PID #{pid}")
    end
  end
end
