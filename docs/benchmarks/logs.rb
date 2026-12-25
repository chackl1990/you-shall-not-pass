# frozen_string_literal: true
require 'objspace'
require 'tmpdir'
require File.expand_path('lib/live_traffic')
require File.expand_path('lib/access')
def bench(tag, n, ops = 1)
  2.times { yield }
  rows=Array.new(Integer(ENV.fetch('RUNS','5'))) do
    GC.start
    before=GC.stat(:total_allocated_objects)
    start=Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
    n.times {yield}
    [1e6*(Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)-start)/(n*ops),
     (GC.stat(:total_allocated_objects)-before).fdiv(n*ops)]
  end
  med=rows.transpose.map{|v| v.sort[v.size/2]}
  puts "%-30s %10.3f us/op %10.3f objects/op [%.3f..%.3f]" % [tag, *med, *rows.map(&:first).minmax]
  puts JSON.generate([tag,rows]) if ENV['RAW']
end
def retained(rows)
  found={}.compare_by_identity
  rows.each do |row|
    found[row]=true
    row.each_value { |v| found[v]=true if v.is_a?(String) }
  end
  found.keys.sum { |obj| ObjectSpace.memsize_of(obj) }
end
$stdout.sync=true
Dir.mktmpdir do |dir|
  Store.setup(dir)
  host=Store.save('hosts','name'=>'Bench')
  scope="hosts:#{host['id']}"
  Logbook.setup
  FileUtils.mkdir_p(Logbook.directory)
  now=Time.now.to_i
  meter=LiveTraffic.new(events:true)
  meter.native_sample(true, {}, now)
  admin={'admin'=>true}
  event={scope:scope,ip:'192.0.2.1',time:"#{now-1}.012",method:'GET',bytes:490,duration:0.123,
         status:200,url:'https://example.test/hello/world',gateway:0,received:155,source:'upstream',scheme:'http3-http1.1',block:''}
  line=JSON.generate(event)+"\n"
  raise 'layout' unless LiveTraffic::NGINX_LINE.match?(line)
  anon=JSON.generate(event.merge(ip:'',method:'',url:''))+"\n"
  # Input freshly captured for each read. 4096 records per scan / archive flush.
  payload=line*4096
  anon_payload=anon*4096
  bench("anonymous meter",6,4096) do
    anon_payload.each_line { |row| meter.send(:record,row,now) }
  end
  bench("saved URL + write",4,4096) do
    payload.each_line { |row| meter.send(:record,row,now) }
    AccessArchive.flush
  end
  old=now-86400
  old_line=line.sub((now-1).to_s,old.to_s)
  65536.times { meter.send(:record,old_line,now) }
  queue=AccessArchive.instance_variable_get(:@pending)
  puts "Queue of #{queue.size} rows, bytes retained Hash+unique String values: #{retained(queue)}"
  AccessArchive.flush
  queue=nil
  puts "Ring bytes retained: #{retained(RamEvents.recent)}"
  access=-> { AccessArchive.history(admin,[scope],scope:scope,ip:'',cursor:'') }
  raise 'scope' unless access.call[:lines].length == 500
  bench('history plain page', 4) { access.call }
  bench('history plain no match', 2) { AccessArchive.history(admin,[scope],scope:scope,ip:'203.0.113.55',cursor:'') }
  AccessArchive.rotate
  raise 'gzip' unless Dir["#{dir}/logs/hosts/**/*.gz"].any?
  bench('history gzip page', 4) { access.call }
  bench('history gzip no match', 2) { AccessArchive.history(admin,[scope],scope:scope,ip:'203.0.113.55',cursor:'') }
  bench('recent page', 16) { AccessArchive.recent(admin,[scope],scope:scope,ip:'',raw:true) }
  bench('recent no match', 2) { AccessArchive.recent(admin,[scope],scope:scope,ip:'203.0.113.55',raw:true) }
  bench('ring', 300) { RamEvents.recent }
  native_rows = [1,2].map do |k|
    (1..100).to_h { |i| ["hosts:#{i}", {requests:k,timed_requests:k,info:0,success:k,redirect:0,client_errors:0,server_errors:0,received:k*100,bytes:k*250,duration_seconds:k*0.1}.freeze] }
  end
  bench("native delta 100 hosts", 120, 2) { native_rows.each { |r| meter.native_sample(true,r,now) } }
  meter.close
  Store.db.disconnect
end
