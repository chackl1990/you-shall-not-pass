# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative '../lib/stream_stats'
require 'rack/mock'

class MonitoringTest < GateTest
  def setup
    super
    @old_path = ENV['YSNP_METRICS_TOKEN_FILE']
    @path = ENV['YSNP_METRICS_TOKEN_FILE'] = File.join(@tmp, 'secret')
    @password = SecureRandom.hex(32)
    @admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    @manager = Store.save('users', 'username'=>'owner', 'enabled'=>true)
    @owned = Store.save('hosts', 'name'=>'private.site', 'manager_ids'=>[@manager['id']], 'enabled'=>true)
    @other = Store.save('streams', 'name'=>'other.site', 'enabled'=>true)
    Logbook.refresh_servers
    @app = Rack::MockRequest.new(App.new)
    @now = Time.now.to_i
    FileUtils.mkdir_p(Logbook.directory)
    File.write(Logbook.active,'')
    @traffic = LiveTraffic.new
    @engine = {active:8, reading:2, writing:1, waiting:5, requests:42, accepted:35, handled:34}
    @probe = Struct.new(:read).new(@engine)
    @monitor = Monitoring.new(traffic:@traffic,status:@probe)
    add("hosts:#{@owned['id']}",404)
    add("streams:#{@other['id']}",502)
    add('admin',403)
    @monitor.sample(now:@now)
  end

  def teardown
    ENV['YSNP_METRICS_TOKEN_FILE'] = @old_path
    @traffic.close
    super
  end

  def add(scope,status)
    File.open(Logbook.active,'a') do |log|
      log.puts JSON.generate(scope:scope, time:Time.at(@now-1).utc.iso8601, ip:'192.0.2.9',
                             status:status, bytes:10, duration:0.25, host:'private.site')
    end
  end

  def request(url, bearer:nil, user:nil, step:'active', protocol:'https', scope:'admin', method:'GET')
    token = Identity.issue('admin',Store.settings,user,step:step) if user
    headers = {'HTTP_X_GATE_SCOPE'=>scope,'HTTP_X_GATE_IP'=>'192.0.2.1',
      'HTTP_COOKIE'=>"__Host-s_#{Identity.digest('admin')[0,12]}=#{token}"}
    headers['HTTP_AUTHORIZATION'] = "Bearer #{bearer}" if bearer
    Monitoring.stub(:current, @monitor) do
      @app.request(method,"#{protocol}://example.test#{url}", headers)
    end
  end

  def test_direct_scrape_by_default
    ENV.delete('YSNP_METRICS_TOKEN_FILE')
    Monitoring.stub(:protected_scrape?, false) do
      assert_equal 200, request('/metrics').status
      assert_equal 403, request('/metrics',method:'POST').status
      assert_equal 403, request('/metrics',protocol:'http').status
      assert_equal 403, request('/metrics?token=no').status
      assert_equal 403, request('/monitoring/live').status
      assert_includes request('/monitoring',user:@admin).body,'No key required'
      list = Store.save('lists', 'type'=>'ip','name'=>'Blocked','entries'=>['192.0.2.1'])
      Store.save('settings',Store.settings.merge('global_ids'=>[list['id']]))
      assert_equal 403, request('/metrics').status
    end
  end

  def test_separate_scrape_credentials_rotation_and_no_secret_echo
    assert_equal 403,request('/metrics',bearer:@password).status
    File.write(@path, @password+"\n")
    assert_equal 403,request('/metrics',user:@admin).status
    assert_equal 403,request('/metrics',bearer:'z'*64).status
    assert_equal 403,request('/metrics',bearer:@password,method:'POST').status
    assert_equal 403,request('/metrics',bearer:@password,protocol:'http').status
    assert_equal 403,request('/metrics?token=redacted',bearer:@password).status
    refute_equal 200,request('/metrics',bearer:@password,scope:"hosts:#{@owned['id']}").status
    result = request('/metrics',bearer:@password)
    assert_equal 200,result.status
    assert_equal Monitoring::TYPE,result['content-type']
    assert_equal 'no-store',result['cache-control']
    assert_nil result['set-cookie']
    refute_match(/192\.0|other\.site|operator|owner/,result.body)
    refute_includes result.body,@password
    assert_includes result.body,"nginx_http_requests_total 42\n"
    assert_includes result.body,"youshallnotpass_http_requests_total 2\n"
    assert_includes result.body,"youshallnotpass_http_request_duration_seconds_total 0.5\n"
    assert_equal 403,request('/monitoring/live',bearer:@password).status
    page = request('/monitoring',user:@admin)
    assert_includes page.body,'Token configured'
    refute_includes page.body,@password
    replacement = SecureRandom.hex(32)
    File.write(@path,replacement)
    assert_equal 403,request('/metrics',bearer:@password).status
    assert_equal 200,request('/metrics',bearer:replacement).status
    File.unlink(@path)
    assert_equal 403,request('/metrics',bearer:replacement).status
  end

  def test_global_network_block_precedes_scrape_and_dashboard_access
    File.write(@path,@password)
    list = Store.save('lists', 'type'=>'ip', 'name'=>'Blocked', 'entries'=>['192.0.2.1'])
    Store.save('settings',Store.settings.merge('global_ids'=>[list['id']]))
    assert_equal 403,request('/metrics',bearer:@password).status
    assert_equal 403,request('/monitoring/live',user:@admin).status
  end

  def test_invalid_token_sources_and_unauthenticated_assets
    ['', 'x'*31, 'x'*129, "#{@password}\nextra", "a"*40+"\xFF".b].each do |bad|
      File.binwrite(@path,bad)
      assert_nil Monitoring.token
    end
    File.rename(@path,@path+'.actual')
    File.write(@path+'.actual',@password)
    File.symlink(@path+'.actual',@path)
    assert_nil Monitoring.token
    %w[monitoring.js monitoring.css].each do |name|
      refute_equal 200,request("/_gate/#{name}").status
      assert_equal 200,request("/_gate/#{name}",user:@manager).status
    end
    assert_equal 403,request('/monitoring/live',user:@admin,step:'verify').status
    assert_equal 403,request('/monitoring/live',user:@admin,method:'POST').status
    assert_equal 403,request('/monitoring',user:@manager).status
  end

  def test_manager_traffic_is_filtered_on_each_request
    response = request('/monitoring/live',user:@manager)
    assert_equal 200, response.status
    assert_equal 'no-store', response['cache-control']
    info = JSON.parse(response.body)
    refute info.key?('nginx')
    assert_equal ["hosts:#{@owned['id']}"],info['hosts'].keys
    assert_equal 1,info['hosts'].values.first['client_errors']
    assert_equal 1,info.dig('traffic','client_errors')
    assert_equal 0,info.dig('traffic','server_errors')
    assert_equal 1.0 / 15,info.dig('traffic','requests_per_second')
    rest = JSON.parse(request('/monitoring/live',user:@admin).body)
    assert_equal 8,rest.dig('nginx','active')
    assert_equal 1,rest.dig('traffic','server_errors')
    assert_equal 20.0 / 15,rest.dig('traffic','bytes_per_second')
    Store.save('hosts',@owned.merge('manager_ids'=>[]))
    assert_equal 403,request('/monitoring/live',user:@manager).status
  end

  def test_update_gauge_uses_stored_result_without_exposing_metadata
    name = 'youshallnotpass_update_available'
    assert_includes @monitor.prometheus, "#{name} 0\n"
    row = Store.save('updates', 'available'=>true, 'label'=>'private-release', 'sha'=>'a' * 40)
    body = @monitor.prometheus
    assert_includes body, "# TYPE #{name} gauge\n#{name} 1\n"
    refute_includes body, row['sha']
    refute_includes body, row['label']
    Store.save('updates', row.merge('available'=>false))
    assert_includes @monitor.prometheus, "#{name} 0\n"
  end

  def test_host_display_name_is_escaped_as_one_label
    Store.save('hosts', @owned.merge('name'=>"Edge \"a\"\\b\nnext", 'domains'=>['hidden.example']))
    Logbook.refresh_servers
    text = @monitor.prometheus
    assert_includes text, 'host_name="Edge \"a\"\\\\b\nnext"'
    refute_includes text, 'hidden.example'
    labels = Logbook.host_names
    @monitor.prometheus
    assert_same labels, Logbook.host_names
    Store.save('hosts', @owned.merge('name'=>'Renamed'))
    Logbook.refresh_servers
    assert_includes @monitor.prometheus, 'host_name="Renamed"'
    assert_equal ['Info (1xx)', 'Success (2xx)', 'Redirect (3xx)', 'Client-Error (4xx)', 'Server-Error (5xx)'], Monitoring::STATUS_CLASSES
  end

  def test_batched_counts_cover_every_class_and_host
    idle = Store.save('hosts', 'enabled'=>false, 'name'=>'idle.example')
    Logbook.refresh_servers
    [101, 200, 307, 401, 599].each { |code| add("hosts:#{@owned['id']}", code) }
    @monitor.sample(now:@now+14)
    assert_includes @monitor.prometheus(now:@now+14), "youshallnotpass_http_requests_total 2\n"
    @monitor.sample(now:@now+15)
    text = @monitor.prometheus(now:@now+15)
    assert_includes text, "youshallnotpass_http_requests_total 7\n"
    assert_equal 10, text.lines.grep(/^youshallnotpass_host_http_responses_total/).size
    [1,1,1,2,1].each_with_index do |count, index|
      [@owned, idle].each do |host|
        assert_includes text, "youshallnotpass_host_http_responses_total{host_id=\"#{host['id']}\",host_name=\"#{host['name']}\",status_class=\"#{Monitoring::STATUS_CLASSES[index]}\"} #{host == idle ? 0 : count}\n"
      end
    end
    assert_includes text, 'host_name="idle.example"'
    Store.save('settings', Store.settings.merge('log_interval'=>3))
    Logbook.refresh_servers
    @monitor.sample(now:@now+16)
    assert_equal 10, @monitor.dashboard(@admin,now:@now+16)[:traffic][:window_seconds]
    [0,61].each { |i| assert_raises(ArgumentError) { Access.validate_settings!('log_interval'=>i) } }
  end

  def test_healthy_probes_are_spaced_out_but_logs_and_recovery_stay_responsive
    Store.save('settings', Store.settings.merge('log_interval'=>1))
    Logbook.refresh_servers
    add("hosts:#{@owned['id']}", 200)
    @probe.read = nil
    [1, 2].each do |offset|
      @monitor.sample(now: @now + offset)
      assert_equal [@now, @engine], @monitor.latest(@now + offset)
    end
    assert_equal 3, @traffic.totals[:requests]
    @monitor.sample(now: @now + 3)
    assert_equal [@now + 3, nil], @monitor.latest(@now + 3)
    @probe.read = @engine
    @monitor.sample(now: @now + 4)
    assert_equal [@now + 4, @engine], @monitor.latest(@now + 4)
    @monitor.sample(now: @now - 1)
    assert_equal [@now - 1, @engine], @monitor.latest(@now - 1)
  end

  def test_private_process_logs
    %w[ruby_management ruby_public].each do |kind|
      Logbook.event(kind, 'Test event')
      url = "/logs?log=#{kind}&format=lines"
      assert_equal 403, request(url,user:@manager).status
      assert_equal 'Test event', JSON.parse(request(url,user:@admin).body).last.last
    end
    assert_equal 403, request('/logs?log=errors&format=lines',user:@manager).status
  end

  def test_process_gauges_survive_a_failed_status_probe_but_expire
    @probe.read = nil
    @monitor.instance_variable_set(:@pid, Process.pid)
    @monitor.instance_variable_set(:@resources, ResourceStats.new)
    @monitor.instance_variable_set(:@streams, StreamStats.new)
    2.times { @monitor.sample(now: @now) }
    body = @monitor.prometheus(now: @now)
    assert_includes body, "nginx_up 0\n"
    assert_includes body, 'youshallnotpass_ruby_management_cpu_percent'
    assert_includes body, 'youshallnotpass_nginx_rss_bytes'
    refute_includes @monitor.prometheus(now: @now + 5), 'youshallnotpass_nginx_rss_bytes'
  end

  def test_missing_and_stale_probes_never_fabricate_zero_traffic
    stale = @monitor.prometheus(now:@now+10)
    assert_includes stale,"nginx_up 0\n"
    assert_includes stale,"youshallnotpass_access_log_up 0\n"
    refute_includes stale,'nginx_connections_active'
    refute_includes stale,'youshallnotpass_http_requests_total'
    @probe.read = nil
    @monitor.sample(now:@now+3)
    info = @monitor.dashboard(@admin,now:@now+3)
    assert_equal({up:false},info[:nginx])
    assert_equal 250,info[:traffic][:average_ms]
  end
end
