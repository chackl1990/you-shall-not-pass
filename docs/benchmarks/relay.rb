# frozen_string_literal: true

require './lib/stream_relay'
require 'objspace'

class BenchRelay < Relay
  def initialize
    super { true }
    @next_review = Float::INFINITY
    @wake, @writer = IO.pipe
  end

  def log(*) = nil

  def tcp(flows)
    @clients = []
    @listeners[:bench] = Listener.new(TCPServer.new('127.0.0.1', 0), {'id'=>1}, 'tcp')
    flows.times do
      from, client = UNIXSocket.pair
      backend, target = UNIXSocket.pair
      @clients << from << target
      buffers = { client => +''.b, backend => +''.b }
      @flows[backend] = Flow.new(@listeners[:bench], client, Addrinfo.tcp('127.0.0.1', 42), backend, now+3600, false, buffers, {})
    end
    @clients.first(2)
  end

  def udp
    @clients = []
    client, target, server = 3.times.map do
      socket = Socket.new(:INET, :DGRAM)
      socket.bind(Addrinfo.udp('127.0.0.1',0))
      socket
    end
    @clients << client << target
    client.connect(server.local_address)
    @listeners[:bench] = Listener.new(server, {'id'=>1}, 'udp', target.local_address)
    @clients
  end

  def close
    @wake.close
    @writer.close
    @clients.each(&:close)
    super
  end
end

def measure(tag, n)
  100.times { yield }
  GC.start
  GC.disable
  before = ObjectSpace.memsize_of_all(String)
  100.times { yield }
  growth = (ObjectSpace.memsize_of_all(String)-before)/100.0
  GC.enable
  puts "#{tag} transient String bytes/operation over 100 iterations without GC = #{growth.round}"
  rounds = Array.new(5) do
    GC.start
    before=GC.stat(:total_allocated_objects)
    start=Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
    n.times {yield}
    cpu=(Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)-start)*1e6/n
    allocations=(GC.stat(:total_allocated_objects)-before).to_f/n
    [cpu, allocations]
  end
  puts "%-15s %7.2f us/op, %5.2f ob/op CPU=%s" % [tag, *rounds.sort[2], rounds.map{|v| v[0].round(2)}]
end

[[1,32_768,10000],[64,512,3000]].each do |flows,bytes,n|
  relay = BenchRelay.new
  src, dst = relay.tcp(flows)
  data = 'Q' * bytes
  out = +''.b
  measure("tcp-#{flows}-#{bytes}", n) do
    src.write(data)
    relay.tick
    relay.tick
    raise 'wrong tcp' unless dst.read(bytes,out) == data
  end
  relay.close
end

relay = BenchRelay.new
src, dst = relay.udp
data = 'U' * 1024
out = +''.b
measure("udp-1024", 5000) do
  src.write(data)
  relay.tick
  received,from = dst.recvfrom(1024,0,out)
  raise 'wrong udp upstream' unless received == data
  dst.send(data,0,from)
  relay.tick
  raise 'wrong udp response' unless src.recv(1024,0,out) == data
end
relay.close
