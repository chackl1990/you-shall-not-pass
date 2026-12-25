# frozen_string_literal: true

# Run from app/ with bundle exec ruby ../docs/benchmarks/management.rb [console|policy|feeds|ranges].
# Use the same script and Ruby version in both checkouts. No outbound traffic.
require 'tmpdir'
require 'objspace'
require 'rack/mock'
require File.expand_path('lib/app')

def rss(field)
  File.read('/proc/self/status')[/^#{field}:\s+(\d+)/, 1]&.to_i
end

def measure(name, iterations, runs: 5)
  3.times { yield } if iterations > 1
  samples = Array.new(runs) do
    GC.start
    before = GC.stat(:total_allocated_objects)
    start = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
    iterations.times { yield }
    cpu = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID) - start
    objects = GC.stat(:total_allocated_objects) - before
    [cpu * 1_000_000 / iterations, objects.fdiv(iterations)]
  end
  cpu, objects = samples.sort[samples.length / 2]
  puts format('%s cpu_us=%.2f objects=%.1f', name, cpu, objects)
end

def console
  Gate.setup
  admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
  manager = Store.save('users', 'username'=>'manager', 'enabled'=>true)
  Store.db.transaction do
    100.times do |i|
      Store.save('hosts', 'name'=>"Host #{i}", 'type'=>'proxy', 'domains'=>["h#{i}.example.test"],
                 'port'=>80, 'target'=>'127.0.0.1', 'scheme'=>'http', 'enabled'=>true,
                 'login'=>'none', 'manager_ids'=>i == 99 ? [manager['id']] : [])
    end
    100.times do |i|
      Store.save('certificates', 'name'=>"Cert #{i}", 'type'=>'import', 'status'=>'ready',
                 'domains'=>["h#{i}.example.test"])
    end
    40.times do |i|
      list = Store.save('user_lists', 'name'=>"List #{i}", 'type'=>'local', 'enabled'=>true)
      25.times { |j| Store.save('members', 'username'=>"member#{j}", 'list_id'=>list['id'], 'enabled'=>true) }
    end
    500.times { Store.save('login_logs', 'scope'=>'admin', 'success'=>true, 'ip'=>'192.0.2.1', 'at'=>Time.now.to_i) }
  end
  client = Rack::MockRequest.new(App.new)
  token = Identity.issue('admin', Store.settings, admin)
  headers = {'HTTP_X_GATE_SCOPE'=>'admin','HTTP_X_GATE_IP'=>'192.0.2.1',
             'HTTP_COOKIE'=>"__Host-s_#{Identity.digest('admin')[0,12]}=#{token}; __Host-csrf=#{'a'*64}"}
  {'/'=>10, '/hosts/new'=>8, '/user_lists'=>3, '/certificates/status'=>35, '/_gate/tabler.min.css'=>50}.each do |path, n|
    measure(path, n) do
      response = client.get("https://gate.test#{path}", headers)
      raise path unless response.status == 200 && !response.body.empty?
    end
  end
  measure('manager', 300) { raise unless Identity.manager?(manager) }
  GC.start
  puts "console_rss_kib=#{rss('VmRSS')} peak_kib=#{rss('VmHWM')} live_ruby_bytes=#{ObjectSpace.memsize_of_all}"
end

def policy
  # Same synthetic 24-level MMDB as the country regression test.
  nodes = (1..24).map { |step| [step == 24 ? 40 : step].pack('N').byteslice(1,3) * 2 }.join
  metadata = "\xe4\x4anode_count\xa1\x18\x4brecord_size\xa1\x18\x4aip_version\xa1\x04\x4ddatabase_type\x47Country".b
  record = "\xe1\x47country\xe1\x48iso_code\x42AT".b
  File.binwrite(Feeds.mmdb, nodes + "\0" * 16 + record + "\xab\xcd\xefMaxMind.com".b + metadata)
  visitor = Access.address('192.0.2.1')
  measure('mmdb', 300) { raise unless Feeds.country(visitor) == 'AT' }
  Feeds.update('cloudflare', ['192.0.2.0/24'], 3600)
  Feeds.update('dns:office.example.test', ['192.0.2.1'], 3600)
  dns = Store.save('lists', 'type'=>'dns', 'name'=>'DNS', 'entries'=>['office.example.test'])
  host = Store.save('hosts', 'name'=>'Office', 'type'=>'proxy', 'enabled'=>true, 'login'=>'none')
  data = {'scope'=>"hosts:#{host['id']}", 'op'=>'check', 'peer'=>'192.0.2.1', 'tls'=>'1'}
  measure('policy', 1000) { raise unless PortalPolicy.new.call(data, access:true).first == 200 }
  host = Store.save('hosts', host.merge('cloudflare_only'=>true, 'allow_ids'=>[dns['id']], 'default_rule'=>'deny'))
  measure('dns_cf', 500) { raise unless PortalPolicy.new.call(data, access:true).first == 200 }
  Store.save('hosts', host.merge('cloudflare_only'=>false, 'allow_ids'=>[], 'default_rule'=>'allow'))
  100.times { |i| Store.save('locks', 'type'=>'soft', 'scope'=>data['scope'], 'rule'=>"198.51.100.#{i}") }
  measure('locks', 100) { raise unless PortalPolicy.new.call(data, access:true).first == 200 }
end

def feeds
  Store.save('settings', Store.settings.merge('geoip_source'=>'paused'))
  Store.db.transaction do
    100.times do |i|
      Store.save('hosts', 'name'=>"Host #{i}", 'enabled'=>true, 'cloudflare_only'=>false)
    end
    entries = Array.new(10_000) { |i| "10.0.#{i / 256}.#{i % 256}" }
    Store.save('lists', 'type'=>'ip', 'entries'=>entries)
    mixed = entries + ['example.test']
    Store.save('lists', 'type'=>'mixed', 'entries'=>mixed)
    Feeds.update('dns:example.test', ['192.0.2.1'], 3600)
  end
  measure('unchanged_feed_tick', 10) { Feeds.tick }
end

def ranges
  values = Array.new(100_000) { |i| "10.#{i / 32768}.#{(i / 128) % 256}.#{i % 128 * 2}" }
  GC.start
  puts "before_rss_kib=#{rss('VmRSS')}"
  index = nil
  measure('build_ranges', 1, runs:1) { index = Access::Ranges.new(values) }
  GC.start
  puts "after_rss_kib=#{rss('VmRSS')} peak_kib=#{rss('VmHWM')}"
  # Only the index's containers. All IPv4 values here are immediate integers.
  size = lambda do |obj|
    ObjectSpace.memsize_of(obj) + case obj
                                  when Hash then obj.values.sum { |v| size.call(v) }
                                  when Array then obj.sum { |v| v.is_a?(Integer) ? 0 : size.call(v) }
                                  else 0
                                  end
  end
  puts "index_bytes=#{size.call(index.instance_variable_get(:@by_family))}"
  ips = %w[10.0.0.0 10.1.2.4 10.3.13.62 10.1.2.3 192.0.2.1].map { |ip| Access.address(ip) }
  measure('five_lookups', 10_000) { raise unless ips.count { |ip| index.include?(ip) } == 3 }
end

$stdout.sync = true
case ARGV.first
when 'ranges' then ranges
when 'policy', 'console', 'feeds'
  Dir.mktmpdir do |dir|
    Store.setup(dir)
    Access.setup
    Identity.setup
    Certificates.setup
    case ARGV.first
    when 'console' then console
    when 'feeds' then feeds
    else policy
    end
    Store.db.disconnect
  end
else abort 'Select console, policy, feeds or ranges'
end
