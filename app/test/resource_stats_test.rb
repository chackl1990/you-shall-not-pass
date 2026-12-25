# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/resource_stats'
require_relative '../lib/stream_stats'
require_relative '../lib/logbook'

class ResourceStatsTest < GateTest
  def test_cgroup_and_worker_changes
    probe = ResourceStats.new(cgroup:@tmp,procfs:@tmp)
    File.write("#{@tmp}/cpu.stat","usage_usec 2000000\n")
    File.write("#{@tmp}/memory.current","1024\n")
    File.write("#{@tmp}/memory.max","max\n")
    FileUtils.mkdir_p("#{@tmp}/20/task/20")
    File.write("#{@tmp}/20/task/20/children",'21')
    process = lambda do |id,cpu|
      FileUtils.mkdir_p("#{@tmp}/#{id}")
      fields = Array.new(50,0) # Include the unused fields after RSS.
      fields[22] = 12345
      fields[11] = cpu * ResourceStats::HZ
      fields[21] = 5
      File.write("#{@tmp}/#{id}/stat","#{id} (nginx worker) #{fields.join(' ')}")
    end
    process.call(20,1)
    process.call(21,2)
    a = probe.sample(20,now:1)
    assert_equal 1024,a[:container_memory_bytes]
    assert_nil a[:container_memory_limit_bytes]
    assert_nil a[:nginx_cpu_percent]
    assert_equal 10*ResourceStats::PAGE,a[:nginx_rss_bytes]
    process.call(21,3)
    File.write("#{@tmp}/cpu.stat","usage_usec 5000000\n")
    b = probe.sample(20,now:3)
    assert_equal 150,b[:container_cpu_percent]
    assert_equal 50,b[:nginx_cpu_percent]
  end

  def test_cpu_below_one_tick_for_all_process_groups
    probe = ResourceStats.new(cgroup: @tmp, procfs: @tmp)
    ids = [Process.pid, 200001, 200002, 200003]
    ids.each do |id|
      FileUtils.mkdir_p("#{@tmp}/#{id}")
      File.write("#{@tmp}/#{id}/stat", "#{id} (test) #{Array.new(22,0).join(' ')}")
    end
    clocks = ids.to_h { |id| [id, 1.0] }
    probe.define_singleton_method(:process_seconds) { |id| clocks.fetch(id) }
    probe.sample(ids[1], public_pid: ids[2], relay_pid: ids[3], now: 1)
    clocks.transform_values! { |v| v + 0.0007 }
    result = probe.sample(ids[1], public_pid: ids[2], relay_pid: ids[3], now: 2)
    %i[nginx ruby_management ruby_public ruby_relay].each { |key| assert_equal 0.07, result[:"#{key}_cpu_percent"] }
  end

  def test_stream_delta
    stats = StreamStats.new
    stats.sample(10)
    stats.change('udp',:upstream_bytes_total,4096)
    stats.change('tcp',:downstream_bytes_total,128)
    snapshot = stats.sample(12)
    assert_equal 2048,snapshot['udp'][:upstream_bps]
    assert_equal 64,snapshot['tcp'][:downstream_bps]
    assert_equal 0,snapshot['tcp'][:upstream_bps]
  end

  def test_bounded_memory_and_no_persistent_access_details
    Logbook.setup
    (RamEvents::CAPACITY+10).times { |i| RamEvents.push('at'=>i) }
    assert_equal RamEvents::CAPACITY,RamEvents.recent.size
    assert_equal 10,RamEvents.recent.last['at']
    RamEvents.reset
    RamEvents.logging = false
    RamEvents.record({'scope'=>'hosts:1','bytes'=>10,'status'=>200,'ip'=>'192.0.2.242'},Time.now.to_i)
    Logbook.tick
    assert_empty RamEvents.recent
    assert_equal 1,Store.db[:http_hours].sum(:requests)
    refute_includes Store.db[:http_hours].all.inspect,'192.0.2.242'
  ensure
    RamEvents.reset
  end

  def test_all_temporary_paths_must_stay_inside_the_managed_root
    root = '/tmp/ysnp-example'
    paths = RuntimeDirectory::BUFFER_PATHS.map { |key, path| "#{key}_temp_path #{root}/#{path};" }.join("\n")
    assert RuntimeDirectory.managed_buffers?(paths, root)
    refute RuntimeDirectory.managed_buffers?(paths.sub("#{root}/proxy", '/data/proxy'), root)
    refute RuntimeDirectory.managed_buffers?(paths.lines.drop(1).join, root)
    refute RuntimeDirectory.managed_buffers?(paths + "\nlocation / { proxy_temp_path /data; }", root)
    RuntimeDirectory::BUFFER_PATHS.each_key do |key|
      assert_raises(ArgumentError) { RamEvents.directives("#{key}_temp_path /data;") }
    end
    assert_equal '# proxy_temp_path /data;', RamEvents.directives('# proxy_temp_path /data;')
    assert_equal 'proxy_max_temp_file_size 0;', RamEvents.directives('proxy_max_temp_file_size 0;')
  end

  def test_legacy_location_and_destination_guard
    row = {'locations'=>[{'advanced'=>'access_log off; proxy_buffering off;'}]}
    RamEvents.normalize(row)
    assert_equal false,row['access_log']
    assert_equal ' proxy_buffering off;',row.dig('locations',0,'advanced')
    assert_raises(ArgumentError) { RamEvents.directives("access_log /data/private.log;") }
    assert_equal '# access_log off;',RamEvents.directives('# access_log off;')
  end

  def test_literal_hash_does_not_hide_managed_directives
    root = '/tmp/ysnp-example'
    paths = RuntimeDirectory::BUFFER_PATHS.map { |key, path| "#{key}_temp_path #{root}/#{path};" }.join("\n")
    [%q{set $fragment "#";}, %q{set $fragment '#';}, %q{set $fragment "a\"#";},
     %q{set $fragment \#;}, %q{set $fragment foo#bar;}, "set $fragment \"a\n#\";"].each do |prefix|
      override = "#{prefix} proxy_temp_path /data;"
      assert_raises(ArgumentError) { RamEvents.directives(override) }
      refute RuntimeDirectory.managed_buffers?("#{paths}\n#{override}", root)
      error = assert_raises(ArgumentError) { RamEvents.directives("#{prefix} access_log /data/private.log;") }
      assert_includes error.message, 'managed by the gateway'
    end
    comment = 'set $fragment "#"; # proxy_temp_path /data; access_log /data/private.log;'
    assert_equal comment, RamEvents.directives(comment)
    assert RuntimeDirectory.managed_buffers?("#{paths}\n#{comment}", root)
  end
end
