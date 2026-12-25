# frozen_string_literal: true

# Run from app with bundle exec ruby -Itest ../docs/benchmarks/metrics.rb
require 'helper'
require File.expand_path('lib/app')
require 'objspace'
require 'digest'
class MetricsBench < GateTest
  def measure(tag, n)
    10.times { yield }
    runs = Integer(ENV.fetch('RUNS', '5'))
    samples = runs.times.map do
      GC.start
      objects = GC.stat(:total_allocated_objects)
      started = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
      n.times { yield }
      elapsed = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID) - started
      [1e6*elapsed/n, (GC.stat(:total_allocated_objects)-objects).fdiv(n)]
    end
    us, objects = samples.sort[samples.length/2]
    GC.start
    GC.disable
    memory = ObjectSpace.memsize_of_all
    10.times { yield }
    delta = (ObjectSpace.memsize_of_all - memory).fdiv(10)
    GC.enable
    printf("%-26s %8.2f us/op %8.1f objects/op %9.1f Ruby bytes/op\n",tag,us,objects,delta)
  ensure
    GC.enable
  end

  def test_metrics
    size = Integer(ENV.fetch('HOSTS','100'))
    n = Integer(ENV.fetch('ITERS','120'))
    now = 1760000000
    admin = {'id'=>9000, 'admin'=>true, 'enabled'=>true}
    manager = {'id'=>9100, 'admin'=>false, 'enabled'=>true}
    FileUtils.mkdir_p(Logbook.directory)
    File.write(Logbook.active,'')
    metrics = %w[ysnp_protocol ysnp_totals ysnp_latency].to_h { |name| [name,{'discarded'=>0,'metrics'=>{}}] }
    metrics['ysnp_protocol']['metrics'] = {'http'=>100,'https'=>400,'http2'=>400,'http3'=>300}
    metrics['ysnp_latency']['metrics'] = %w[request upstream].to_h do |kind|
      [kind, {'hist'=>AngieMetrics::LIMITS.each_with_index.to_h { |le,i| [le,(i+1)*5] }, 'sum'=>400.5}]
    end
    totals = metrics['ysnp_totals']['metrics']
    zones = size.times.to_h do |i|
      name = "web#{i}.example.org"
      row = Store.save('hosts', 'name'=>name,'type'=>'proxy','target'=>'127.0.0.1','port'=>9090,'scheme'=>'https',
        'login'=>'none','allow_ids'=>[],'deny_ids'=>[],'access_log'=>true,'manager_ids'=>(i.even? ? [9100] : []),
        'domains'=>[name],"force_ssl"=>true,'locations'=>[],'http2'=>true,'http3'=>true,'advanced'=>'','enabled'=>true)
      key = "hosts_#{row['id']}"
      {success:20,redirect:1,client_errors:1,server_errors:1,bytes:15_000,received:1200,seconds:0.23}.each { |k,v| totals["#{key}_#{k}"] = v }
      [key,{requests:{total:23,processing:1,discarded:0},responses:{'200'=>20,'301'=>1,'404'=>1,'500'=>1},data:{sent:15000,received:1200},ssl:{handshaked:20,reuses:2,failed:1,timedout:0}}]
    end
    Logbook.refresh_servers
    root = {http:{server_zones:zones,metric_zones:metrics},slabs:{'http'=>{'pages'=>{'used'=>11,'free'=>344}}}}
    body = JSON.generate(root)
    root[:http][:server_zones].first.last[:requests][:processing] = 2
    body2 = JSON.generate(root)
    idx = 0
    input = [body,body2]
    monitor = Monitoring.new
    traffic = monitor.instance_variable_get(:@traffic)
    traffic.tick(now:now,interval:30,hosts:Logbook.host_ids)
    engine = {active:8, reading:2, writing:1, waiting:5, requests:42, accepted:35, handled:34}
    # Exercise the actual native reader and summary reuse. Supply system/relay
    # fields privately, so the benchmark excludes their independent I/O.
    monitor.instance_variable_set(:@status, Struct.new(:read).new(engine))
    monitor.instance_variable_set(:@streams, Struct.new(:pid, :sample).new(nil,{}))
    resources = Object.new
    def resources.sample(...) = {}
    monitor.instance_variable_set(:@resources, resources)
    NginxStatus.stub(:response, body) { monitor.send(:sample_system, now, Process.pid) }
    assert_equal size + 1, monitor.dashboard(admin,now:now)[:hosts].size
    assert_equal (size + 1) / 2, monitor.dashboard(manager,now:now)[:hosts].size
    assert_includes monitor.prometheus(now:now), 'angie_native_metrics_up 1'
    puts "Hosts: #{size}, native bytes: #{body.bytesize}"
    puts "Prometheus #{Digest::SHA256.hexdigest(monitor.prometheus(now:now))}"
    puts "Admin JSON #{Digest::SHA256.hexdigest(JSON.generate(monitor.dashboard(admin,now:now)))}"
    puts "Manager JSON #{Digest::SHA256.hexdigest(JSON.generate(monitor.dashboard(manager,now:now)))}"
    measure('Admin dashboard + JSON', n) { JSON.generate(monitor.dashboard(admin,now:now)) }
    measure('Manager dashboard + JSON', n) { JSON.generate(monitor.dashboard(manager,now:now)) }
    measure('Prometheus output', n) { monitor.prometheus(now:now) }
    changing = false
    NginxStatus.stub(:response, ->(*) { changing ? input[idx ^= 1] : body }) do
      measure('Native idle poll', n) { monitor.send(:sample_system, now, Process.pid) }
      changing = true
      measure('Native changing poll', n) { monitor.send(:sample_system, now, Process.pid) }
    end
    server = TCPServer.new('127.0.0.1', 0)
    ENV['NRG_STATUS_PORT']=server.local_address.ip_port.to_s
    message = "HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\n\r\n#{body}".b
    peer = Thread.new do
      loop do
        client = server.accept
        client.gets("\r\n\r\n")
        client.write(message)
        client.close
      end
    end
    measure('Native loopback response', n) do
      actual = NginxStatus.response(AngieMetrics::REQUEST, limit: AngieMetrics::LIMIT)
      raise 'Unexpected response' unless body == actual
    end
    peer.kill.join
    server.close
    probe = ResourceStats.new(cgroup:@tmp,procfs:@tmp)
    File.write("#{@tmp}/cpu.stat","usage_usec 2000000\n")
    File.write("#{@tmp}/memory.current","1024\n")
    File.write("#{@tmp}/memory.max","max\n")
    FileUtils.mkdir_p("#{@tmp}/50000/task/50000")
    File.write("#{@tmp}/50000/task/50000/children",'50001 50002 50003 50004')
    [Process.pid,*(50000..50006)].each do |id|
      FileUtils.mkdir_p("#{@tmp}/#{id}")
      File.write("#{@tmp}/#{id}/stat","#{id} (ruby worker) S #{Array.new(49,1200).join(' ')}")
    end
    measure('Resource stats + IO', n) { probe.sample(50000, public_pid:50005, relay_pid:50006) }
  ensure
    traffic&.close
  end
end
