# frozen_string_literal: true

require 'socket'
require 'ipaddr'
require_relative '../lib/stream_stats'

# A dedicated event loop owns stream sockets so browser revocation can tear down
# one IP's live TCP sessions and UDP associations without reloading Nginx or
# disconnecting other clients. No forwarded HTTP headers enter this process.
class Relay
  Listener = Struct.new(:socket, :record, :protocol, :destination)
  Flow = Struct.new(:listener, :client, :peer, :backend, :deadline, :pending, :buffers, :eof, :grant)
  CAPACITY = 384
  SERVICE_RESERVE = 4
  MAX_RESERVED = 96
  DEFAULT_SERVICE_LIMIT = 112
  DEFAULT_CLIENT_LIMIT = 32
  CHUNK = 32_768
  HOUSEKEEPING_INTERVAL = 0.5

  attr_reader :stats

  def initialize(&decision)
    @stats = StreamStats.new
    @decision = decision
    @listeners = {}
    @flows = {}
    @associations = {}
    @service_counts = Hash.new(0)
    @client_counts = Hash.new(0)
    @service_ids = {}
    @reserved_slots = 0
    @next_review = 0
    @denied = {}
    # The event loop sends datagrams synchronously and copies pending TCP
    # data into each flow before reading again. One scratch buffer suffices.
    @read_buffer = +''.b
    @stopped = false
  end

  def run
    tick until @stopped
  ensure
    close
  end

  def stop
    @stopped = true
    Store.wake_relay
  end

  def close
    @revision = nil
    @flows.values.each { |f| drop(f) }
    @listeners.each_value { |listener| listener.socket.close }
    @listeners.clear
    @service_ids.clear
    @reserved_slots = 0
  end

  def tick
    review if now >= @next_review
    if @listeners.empty? && !@wake
      # Retry failed binds, but an empty configuration needs no polling.
      return sleep(HOUSEKEEPING_INTERVAL) unless @revision
      Store.wait_for_streams(@revision)
      @next_review = 0
      return
    end

    readable = {}
    @listeners.each_value { |listener| readable[listener.socket] = listener }
    writable = {}
    @flows.each_value do |flow|
      if flow.pending
        writable[flow.backend] = flow
      elsif flow.client.nil?
        readable[flow.backend] = flow
      else
        client = flow.client
        backend = flow.backend
        to_client = !flow.buffers[client].empty?
        to_backend = !flow.buffers[backend].empty?
        readable[client] = flow unless to_backend || flow.eof[client]
        writable[client] = flow if to_client
        readable[backend] = flow unless to_client || flow.eof[backend]
        writable[backend] = flow if to_backend
      end
    end
    readable[@wake] = nil if @wake
    timeout = [@next_review - now, 0].max unless @wake && @flows.empty? && @revision && !@stats.dirty
    ready = IO.select(readable.keys, writable.keys, [], timeout)
    return unless ready
    return reload_configuration if @wake && ready.first.include?(@wake)
    ready[0].each do |io|
      next if io.closed?
      item = readable.fetch(io)
      item.is_a?(Listener) ? accept(item) : receive(item, io)
    end
    ready[1].each { |io| flush(writable.fetch(io), io) unless io.closed? }
  end

  private

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def permitted?(listener, peer, protocol = nil)
    result = @decision.arity == 2 ? @decision.call(listener.record['id'], peer.ip_address) :
      @decision.call(listener.record['id'], peer.ip_address, protocol)
    result == true || result.is_a?(String) ? result : false
  rescue StandardError => e
    warn "Stream authorization unavailable (#{e.class})"
    false
  end

  def client_key(listener, peer)
    ip = IPAddr.new(peer.ip_address)
    ip = ip.native if ip.ipv4_mapped?
    [listener.record.fetch('id'), ip.ipv6? ? ip.mask(64).to_s : ip.to_s]
  end

  def quota_available?(listener, peer)
    service = listener.record.fetch('id')
    # A busy stream cannot consume the last shared capacity of idle streams.
    # At most 96 slots are reserved globally; counts change only on admission/close.
    own = @service_ids.key?(service) ? [SERVICE_RESERVE - @service_counts[service], 0].max : 0
    reserved = (@reserved_slots - own).clamp(0, MAX_RESERVED)
    @flows.size < CAPACITY - reserved &&
      @service_counts[service] < listener.record.fetch('connection_limit', DEFAULT_SERVICE_LIMIT) &&
      @client_counts[client_key(listener, peer)] < listener.record.fetch('client_connection_limit', DEFAULT_CLIENT_LIMIT)
  end

  def count_flow(flow, change)
    service = flow.listener.record.fetch('id')
    before = [SERVICE_RESERVE - @service_counts[service], 0].max
    keys = [[@service_counts, service], [@client_counts, client_key(flow.listener, flow.peer)]]
    keys.each do |counts, key|
      counts[key] += change
      counts.delete(key) if counts[key].zero?
    end
    @reserved_slots += [SERVICE_RESERVE - @service_counts[service], 0].max - before if @service_ids.key?(service)
  end

  def admit(listener, peer)
    key = [listener.record.fetch('id'), peer.ip_address, listener.protocol]
    return false if @denied.key?(key)

    result = quota_available?(listener, peer) && permitted?(listener, peer, listener.protocol)
    @denied[key] = true if !result && @denied.size < CAPACITY
    @stats.change(listener.protocol, :rejected_total) unless result
    log(listener, peer, result ? 200 : 403)
    result
  end

  def log(listener, peer, status)
    record = listener.record
    return unless RamEvents.active? && RamEvents.global? && RamEvents.details?(record)
    RamEvents.push('scope'=>"streams:#{record['id']}", 'ip'=>peer.ip_address, 'at'=>Time.now.to_i,
                   'method'=>listener.protocol.upcase, 'status'=>status, 'bytes'=>0)
  end

  def review
    @denied.clear
    stamp = now
    @next_review = stamp + HOUSEKEEPING_INTERVAL
    refresh_configuration(stamp)

    # Listener changes, denied peers and socket deadlines must stay responsive
    # even when the administrator chooses a long permission check interval.
    check = stamp >= @next_check
    @next_check = stamp + @check_interval if check
    @next_review = @next_check if @next_check < @next_review
    return if @flows.empty?

    allowed = {} if check
    @flows.each_value do |flow|
      if stamp >= flow.deadline
        drop(flow)
        next
      end
      next unless check
      key = [flow.listener.record['id'], flow.peer.ip_address]
      allowed[key] = permitted?(flow.listener, flow.peer) unless allowed.key?(key)
      next if allowed[key] && allowed[key] == (flow.grant || true)
      log(flow.listener, flow.peer, 403)
      drop(flow)
    end
  rescue StandardError => e
    close
    warn "Stream refresh failed, closing listeners (#{e.class})"
  end

  def refresh_configuration(stamp)
    revision = Store.stream_revision
    return if revision.equal?(@revision)
    @check_interval = Access.stream_check_interval(Store.settings)
    records = Store.all('streams').select { |s| s.fetch('enabled', true) }
    Proxy.validate_streams(records)
    refresh_listeners(revision, records)
    @next_check = stamp
  end

  def refresh_listeners(revision, records)
    desired = {}
    records.each do |record|
      %w[tcp udp].each do |protocol|
        next unless record[protocol]
        addresses = ENV['NRG_IPV6'] == '0' ? ['0.0.0.0'] : ['0.0.0.0', '::']
        addresses.each { |address| desired[[protocol, address, Integer(record['incoming_port'].to_s, 10)]] = record }
      end
    end
    @listeners.delete_if do |key, listener|
      if listener.record != desired[key]
        @flows.values.each { |flow| drop(flow) if flow.listener.equal?(listener) }
        listener.socket.close
        true
      end
    end
    desired.each do |key, record|
      next if @listeners.key?(key)
      @listeners[key] = bind(*key, record)
    rescue SocketError, SystemCallError => e
      warn "Stream #{record['id']} unavailable (#{e.class})"
    end
    @service_ids = @listeners.values.to_h { |listener| [listener.record.fetch('id'), true] }
    @reserved_slots = @service_ids.keys.sum { |id| [SERVICE_RESERVE - @service_counts[id], 0].max }
    # Retry a failed bind even if no further configuration change occurs.
    @revision = @listeners.size == desired.size ? revision : nil
  end

  def bind(protocol, address, number, record)
    type = protocol == 'tcp' ? Socket::SOCK_STREAM : Socket::SOCK_DGRAM
    target = if protocol == 'tcp' && record['stream_tls']
               Addrinfo.unix(record.fetch('tls_socket') { Proxy.stream_socket(record) })
             else
               Addrinfo.getaddrinfo(record.fetch('target'), Integer(record['port'].to_s, 10), nil, type,
                                    0, 0, timeout: 1).first
             end
    local = Addrinfo.getaddrinfo(address, number, nil, type).first
    io = Socket.new(local.afamily, type)
    io.setsockopt(:SOCKET, :REUSEADDR, 1) if protocol == 'tcp'
    io.setsockopt(:IPV6, :V6ONLY, 1) if local.ipv6?
    io.bind(local)
    io.listen(128) if protocol == 'tcp'
    Listener.new(io, record, protocol, target)
  rescue StandardError
    io&.close
    raise
  end

  def accept(listener)
    return packet(listener) if listener.protocol == 'udp'
    accepted = listener.socket.accept_nonblock(exception: false)
    return if accepted == :wait_readable
    client, peer = accepted
    begin
      admitted = admit(listener, peer)
    ensure
      client.close unless admitted
    end
    return unless admitted
    dest = listener.destination
    backend = Socket.new(dest.afamily, :STREAM)
    pending = backend.connect_nonblock(dest, exception: false) == :wait_writable
    buffers = { client => +''.b, backend => +''.b }
    @stats.change("tcp",:active)
    @stats.change("tcp",:opened_total)
    flow = @flows[backend] = Flow.new(listener, client, peer, backend, now + (pending ? 5 : 3600), pending, buffers, {}, admitted)
    count_flow(flow, 1)
    flow_opened(flow) unless pending
  rescue SystemCallError, IOError
    if flow
      drop(flow)
    else
      client&.close
      backend&.close
    end
  end

  def packet(listener)
    incoming = listener.socket.recvfrom_nonblock(65_535, 0, @read_buffer, exception: false)
    return if incoming == :wait_readable
    data, peer = incoming
    key = [listener.socket, peer.to_sockaddr]
    flow = @associations[key]
    if flow && now >= flow.deadline
      drop(flow)
      flow = nil
    end
    unless flow
      grant = admit(listener, peer)
      return unless grant
      dest = listener.destination
      backend = Socket.new(dest.afamily, :DGRAM)
      backend.connect(dest)
      flow = Flow.new(listener, nil, peer, backend, nil, nil, nil, nil, grant)
      @stats.change("udp",:active)
      @stats.change("udp",:opened_total)
      @flows[backend] = @associations[key] = flow
      count_flow(flow, 1)
      flow_opened(flow)
    end
    flow.deadline = now + 60
    sent = flow.backend.write_nonblock(data, exception: false)
    @stats.change("udp",:upstream_bytes_total,sent) if sent.is_a?(Integer)
  rescue SystemCallError, IOError
    flow ? drop(flow) : backend&.close
  end

  def receive(flow, source)
    unless flow.client
      return drop(flow) if now >= flow.deadline
      packet = source.recv_nonblock(65_535, 0, @read_buffer, exception: false)
      return if packet == :wait_readable
      sent = flow.listener.socket.send(packet, Socket::MSG_DONTWAIT, flow.peer)
      @stats.change("udp",:downstream_bytes_total,sent)
      return
    end

    data = source.read_nonblock(CHUNK, @read_buffer, exception: false)
    return if data == :wait_readable
    destination = opposite(flow, source)
    if data.nil?
      flow.eof[source] = true
      destination.shutdown(Socket::SHUT_WR)
      drop(flow) if flow.eof.size == 2
    else
      flow.buffers[destination] << data
      flow.deadline = now + 3600
    end
  rescue SystemCallError, IOError
    drop(flow)
  end

  def opposite(flow, io)
    io == flow.client ? flow.backend : flow.client
  end

  def flush(flow, destination)
    if flow.pending
      return drop(flow) if destination.getsockopt(:SOCKET, :ERROR).int != 0
      flow.pending = false
      flow_opened(flow)
      flow.deadline = now + 3600
      return
    end
    bytes = flow.buffers[destination]
    sent = destination.write_nonblock(bytes, exception: false)
    return if sent == :wait_writable
    @stats.change("tcp", destination == flow.client ? :downstream_bytes_total : :upstream_bytes_total, sent)
    sent == bytes.bytesize ? bytes.clear : bytes.slice!(0,sent)
  rescue SystemCallError, IOError
    drop(flow)
  end

  # Only the isolated child reports established sockets to Management.
  def flow_opened(flow); end
  def flow_closed(flow); end

  def drop(flow)
    return unless @flows.delete(flow.backend)
    count_flow(flow, -1)
    @stats.change(flow.listener.protocol,:active,-1)
    @associations.delete([flow.listener.socket, flow.peer.to_sockaddr]) unless flow.client
    flow_closed(flow)
    flow.backend.close
    flow.client&.close
  end
end
