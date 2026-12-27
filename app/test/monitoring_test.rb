# frozen_string_literal: true

require_relative 'helper'
require_relative 'login_form_client'
require_relative '../lib/app'
require_relative '../lib/stream_stats'
require 'rack/mock'

class MonitoringTest < GateTest
  include LoginFormClient
  def setup
    super
    @old_path = ENV['YSNP_METRICS_TOKEN_FILE']
    @path = ENV['YSNP_METRICS_TOKEN_FILE'] = File.join(@tmp, 'secret')
    @password = SecureRandom.hex(32)
    @admin = Store.save('users', 'password_hash'=>action_hash, 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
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
                             status:status, bytes:10, received:100, duration:0.25, host:'private.site')
    end
  end

  def request(url, bearer:nil, user:nil, step:'active', protocol:nil, scope:nil, method:'GET', form:nil, csrf:true)
    scope ||= url.split('?').first == '/metrics' ? 'metrics' : 'admin'
    protocol ||= scope == 'metrics' ? 'http' : 'https'
    token = Identity.issue('admin',Store.settings,user,step:step) if user
    headers = {'HTTP_X_GATE_SCOPE'=>scope,'HTTP_X_GATE_IP'=>'192.0.2.1',
      'HTTP_COOKIE'=>"__Host-s_#{Identity.digest('admin')[0,12]}=#{token}"}
    headers['HTTP_AUTHORIZATION'] = "Bearer #{bearer}" if bearer
    if form
      headers['HTTP_COOKIE'] += "; __Host-csrf=#{'a'*64}"
      headers[:params] = csrf ? "_csrf=#{'a'*64}&#{form}" : form
      if csrf && user == @admin && %w[/monitoring /monitoring/allow].include?(url)
        headers[:params] += "&_confirmation=#{Rack::Utils.escape(action_proof(token, url))}"
      end
      method = 'POST'
    end
    Monitoring.stub(:current, @monitor) do
      @app.request(method,"#{protocol}://example.test#{url}", headers)
    end
  end

  def test_collection_switch_is_only_on_monitoring_and_requires_an_admin
    path = '/monitoring/collection'
    form = 'monitoring_enabled=0'
    assert_equal true, Store.settings.fetch('monitoring_enabled')
    assert_includes request('/monitoring', user:@admin).body, 'Enable monitoring'
    refute_includes request('/settings', user:@admin).body, 'name="monitoring_enabled"'
    refute_includes request('/settings', user:@admin).body, 'name="persist_access_log"'
    assert_equal 403, request(path, user:@manager, form:form).status
    assert_equal 403, request(path, user:@admin, form:form, csrf:false).status
    assert_equal 422, request(path, user:@admin, form:'monitoring_enabled=bad').status
    assert Store.monitoring?
    Proxy.stub(:apply, true) do
      assert_equal 303, request(path, user:@admin, form:form).status
      refute Store.monitoring?
      assert_equal 303, request(path, user:@admin, form:form+'&monitoring_enabled=1').status
      assert Store.monitoring?
    end
  end

  def test_switch_is_commit_scoped_and_hides_samplers_and_dashboard_queries
    assert Store.monitoring?
    Store.db.transaction(rollback: :always) do
      Store.save('settings', Store.settings.merge('monitoring_enabled'=>false))
      assert Store.monitoring?
    end
    assert Store.monitoring?
    Store.save('settings', Store.settings.merge('monitoring_enabled'=>false))
    refute Store.monitoring?
    assert_equal 404, request('/metrics', bearer:@password).status
    assert_equal 404, request('/monitoring/live', user:@manager).status
    assert_equal 204, request('/logs?log=errors&format=lines', user:@admin).status
    assert_equal 403, request('/logs?log=errors&format=lines', user:@manager).status
    assert_equal 200, request('/logs?log=audit&format=lines', user:@manager).status
    Logbook.stub(:history, ->(*) { flunk 'Inactive dashboards must not query history' }) do
      [@admin, @manager].each do |user|
        result = request('/', user:user)
        assert_equal 200, result.status
        refute_includes result.body, '/_gate/monitoring.js'
        refute_includes result.body, 'Angie · HTTP history'
        assert_includes result.body, 'Monitoring is off'
      end
    end
  end

  def test_monitoring_workers_stop_and_reopen_from_end_of_file
    service = Struct.new(:pid, :capturing) do
      def capture_errors = self.capturing = true
      def pause_errors = self.capturing = false
    end.new
    stats = StreamStats.new
    Store.save('settings', Store.settings.merge('monitoring_enabled'=>false))
    Logbook.refresh_servers
    LiveTraffic.stub(:new, -> { flunk 'Unexpected file open' }) do
      Monitoring.supervise(service, stats, nil)
      assert_nil Monitoring.current
      refute service.capturing
    end
    stats.change('tcp', :active)
    stats.change('tcp', :upstream_bytes_total, 77)
    2.times do
      add("hosts:#{@owned['id']}", 500)
      Store.save('settings', Store.settings.merge('monitoring_enabled'=>true))
      Logbook.refresh_servers
      Monitoring.configure
      running = Monitoring.current
      assert service.capturing
      assert_equal 0, stats.sample['tcp'][:upstream_bytes_total]
      assert_equal 1, stats.sample['tcp'][:active]
      workers = [running.instance_variable_get(:@sampler), running.instance_variable_get(:@logs),
                 AccessArchive.instance_variable_get(:@writer)]
      assert workers.all?(&:alive?)
      assert_equal 0, running.instance_variable_get(:@traffic).totals[:requests]
      Store.save('settings', Store.settings.merge('monitoring_enabled'=>false))
      Logbook.refresh_servers
      Monitoring.configure
      assert_nil Monitoring.current
      refute service.capturing
      refute workers.any?(&:alive?)
      assert_empty running.instance_variable_get(:@traffic).instance_variable_get(:@tails)
    end
  ensure
    Monitoring.shutdown
  end

  def test_generated_metrics_key_is_private_stable_and_separate_from_api_tokens
    Monitoring.stub(:external_token?, false) do
      assert_equal 403, request('/metrics').status
      assert_equal 403, request('/metrics',user:@admin).status
      assert_equal 403, request('/monitoring',user:@manager).status
      admin_page = request('/monitoring',user:@admin)
      assert_equal 200, admin_page.status
      assert_equal 'no-store', admin_page['cache-control']
      assert_includes admin_page.body, 'Copy key'
      assert_includes admin_page.body, 'credentials_file:'
      key = admin_page.body[/id="metrics-key"[^>]+value="([^"]+)"/,1]
      assert_match Monitoring::TOKEN, key
      assert_equal key, Store.metrics_key
      encrypted = Store.db[:metrics_auth].get(:encrypted_key)
      refute_includes encrypted, key
      assert_equal key, Store.decrypt(encrypted)
      assert_equal 200, request('/metrics',bearer:key).status
      assert_equal 403, request('/metrics',bearer:@password).status
      assert_equal 401, request('/api/v1/users/me',bearer:key).status
      api = ApiTokens.issue(@admin).fetch(:token)
      assert_equal 403, request('/metrics',bearer:api).status
      [request('/metrics',bearer:key),request('/api/settings',bearer:api),
       request('/monitoring/live',user:@admin),request('/monitoring',user:@manager),
       request('/monitoring'),request('/login'),request('/',user:@admin)].each do |response|
        refute_includes response.body, key
      end
      refute_includes request('/',user:@manager).body, 'href="/monitoring"'
      Store.setup(@tmp)
      assert_equal key, Store.metrics_key
      assert_equal 200, request('/metrics',bearer:key).status
      Store.db[:metrics_auth].update(encrypted_key:'invalid')
      Store.setup(@tmp)
      assert_equal 403, request('/metrics',bearer:key).status
      assert_includes request('/monitoring',user:@admin).body,'Scraping is blocked'
    end
  end

  def test_metrics_key_toggle_requires_admin_and_csrf_and_survives_restart
    Monitoring.stub(:external_token?, false) do
      key = Store.metrics_key
      off = 'require_key=0'
      assert_equal 403, request('/monitoring', user:@manager, form:off).status
      assert_equal 403, request('/monitoring', user:@admin, form:off, csrf:false).status
      assert_equal 422, request('/monitoring', user:@admin, form:'require_key=bad').status
      assert_equal 422, request('/monitoring', user:@admin, form:'').status
      assert_equal 403, request('/metrics').status
      assert_equal 303, request('/monitoring',user:@admin,form:off).status
      Store.setup(@tmp)
      refute Store.metrics_key_required?
      assert_equal 200, request('/metrics').status
      assert_equal 403, request('/metrics',method:'POST').status
      assert_equal 403, request('/metrics',protocol:'https').status
      assert_equal 403, request('/metrics?token=no').status
      assert_equal 403, request('/monitoring/live').status
      page = request('/monitoring',user:@admin).body
      assert_includes page,'No key required'
      refute_includes page,'credentials_file:'
      refute_includes page,key
      list = Store.save('lists', 'type'=>'ip','name'=>'Blocked','entries'=>['192.0.2.1'])
      Store.save('settings',Store.settings.merge('global_ids'=>[list['id']]))
      assert_equal 403, request('/metrics').status
      Store.save('settings',Store.settings.merge('global_ids'=>[], 'monitoring_enabled'=>false))
      assert_equal 404, request('/metrics').status
      assert_includes request('/',user:@admin).body, 'href="/monitoring"'
      assert_includes request('/monitoring',user:@admin).body, 'HTTP 404'
      assert_equal 303, request('/monitoring',user:@admin,form:'require_key=0&require_key=1').status
      assert_equal 404, request('/metrics',bearer:key).status
      Store.save('settings',Store.settings.merge('monitoring_enabled'=>true))
      assert Store.metrics_key_required?
      assert_equal 403, request('/metrics').status
      assert_equal 200, request('/metrics',bearer:key).status
      refute_includes Store.all('audit').to_s,key
    end
  end

  def test_external_secret_overrides_a_disabled_local_policy
    Store.require_metrics_key(false)
    assert_equal 403, request('/metrics').status
    File.write(@path,@password)
    assert_equal 403, request('/monitoring',user:@admin,form:'require_key=0').status
    assert_equal 403, request('/metrics',bearer:Store.metrics_key).status
    assert_equal 200, request('/metrics',bearer:@password).status
    page = request('/monitoring',user:@admin).body
    refute_includes page, Store.metrics_key
    refute_includes page, 'metrics-key-form'
    File.unlink(@path)
    assert_equal 403, request('/metrics').status
    assert_equal 403, request('/metrics',bearer:@password).status
    assert_includes request('/monitoring',user:@admin).body, 'Check token file'
  end

  def test_disappearing_default_mount_does_not_reopen_keyless_access
    ENV.delete('YSNP_METRICS_TOKEN_FILE')
    Store.require_metrics_key(false)
    instance = Class.new(Monitoring)
    missing = ->(*) { raise Errno::ENOENT }
    File.stub(:lstat, missing) { assert instance.authorized?(nil) }
    File.stub(:lstat, true) { refute instance.authorized?(nil) }
    File.stub(:lstat, missing) { refute instance.authorized?(nil) }
  end

  def test_angie_export_uses_distinct_listener_and_service_names
    Isolation.stub(:states, {nginx: true}) do
      body = @monitor.prometheus(now: @now)
      refute_match(/nginx/i, body)
      assert_includes body, 'youshallnotpass_landlock_enabled{process="angie"} 1'
      assert_equal 1, body.lines.grep(/^angie_connections_active /).size
      assert_includes body, "angie_http_listener_requests_total 42\n"
      refute_includes body, "# TYPE angie_http_requests_total "
    end
  end

  def test_separate_scrape_credentials_rotation_and_no_secret_echo
    assert_equal 403,request('/metrics',bearer:@password).status
    File.write(@path, @password+"\n")
    assert_equal 403,request('/metrics',user:@admin).status
    assert_equal 403,request('/metrics',bearer:'z'*64).status
    assert_equal 403,request('/metrics',bearer:@password,method:'POST').status
    assert_equal 403,request('/metrics',bearer:@password,protocol:'https').status
    assert_equal 403,request('/metrics?token=redacted',bearer:@password).status
    refute_equal 200,request('/metrics',bearer:@password,scope:"hosts:#{@owned['id']}").status
    assert_equal 404, request('/metrics',bearer:@password,scope:'admin').status
    assert_equal 404, request('/login',scope:'metrics').status
    result = request('/metrics',bearer:@password)
    assert_equal 200,result.status
    assert_equal Monitoring::TYPE,result['content-type']
    assert_equal 'no-store',result['cache-control']
    assert_nil result['set-cookie']
    refute_match(/192\.0|other\.site|operator|owner/,result.body)
    refute_includes result.body,@password
    assert_includes result.body,"angie_http_listener_requests_total 42\n"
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

  def test_metrics_allow_lists_are_admin_only_and_apply_to_the_peer
    path = '/monitoring/allow'
    local = Store.save('lists', 'type'=>'network', 'name'=>'Local', 'entries'=>['192.0.2.0/28','2001:db8::1-2001:db8::5'])
    other = Store.save('lists', 'type'=>'ip', 'name'=>'Other', 'entries'=>['198.51.100.4'])
    names = Store.save('lists', 'type'=>'dns', 'name'=>'Names', 'entries'=>['host.example.org'])
    empty = 'metrics_allow_ids[]='
    restricted = "#{empty}&metrics_allow_ids[]=#{other['id']}"
    both = "#{restricted}&metrics_allow_ids[]=#{local['id']}"
    File.write(@path, @password)
    assert_equal 200, request('/metrics', bearer:@password).status
    assert_equal 403, request(path, user:@manager, form:restricted).status
    assert_equal 403, request(path, user:@admin, form:restricted, csrf:false).status
    assert_equal 303, request(path, user:@admin, form:restricted).status
    assert_equal 403, request('/metrics', bearer:@password).status
    assert_equal 200, request('/monitoring/live', user:@admin).status
    ['invalid=1', "#{empty}&metrics_allow_ids[]=99999", "#{empty}&metrics_allow_ids[]=#{names['id']}", 'metrics_allow_ids=0'].each do |bad|
      assert_equal 422, request(path, user:@admin, form:bad).status
      assert_equal [other['id']], Store.settings['metrics_allow_ids']
    end
    assert_equal 303, request(path, user:@admin, form:both).status
    assert_equal 403, request('/metrics').status
    assert_equal 200, request('/metrics', bearer:@password).status
    Access.stub(:metrics_ranges, ->(*) { flunk 'Repeated scrapes must reuse the compiled ranges' }) do
      assert_equal :allow, Access.check(nil,'2001:db8::3',scope:'admin',metrics:true)
      assert_equal :deny, Access.check(nil,'2001:db8::6',scope:'admin',metrics:true)
    end
    assert_raises(ArgumentError, Sequel::DatabaseError) { Management.delete('lists', local['id'], @admin) }
    assert_raises(ArgumentError, Sequel::DatabaseError) { Management.save('lists', local.merge('type'=>'dns','entries'=>['example.org']), @admin) }
    Store.save('settings', Store.settings.merge('global_ids'=>[local['id']]))
    assert_equal 403, request('/metrics', bearer:@password).status
    Store.save('settings', Store.settings.merge('global_ids'=>[]))
    Store.save('lists', local.merge('enabled'=>false))
    assert_equal 403, request('/metrics', bearer:@password).status
    Store.save('lists', local.merge('entries'=>[]))
    assert_equal 403, request('/metrics', bearer:@password).status
    Store.save('lists', local)
    assert_equal 200, request('/metrics', bearer:@password).status
    Store.setup(@tmp)
    assert_equal [other['id'], local['id']], Store.settings['metrics_allow_ids']
    assert_equal 200, request('/metrics', bearer:@password).status
    Store.delete('lists', other['id'])
    assert_equal 403, request('/metrics', bearer:@password).status
    assert_equal 303, request(path, user:@admin, form:empty).status
    assert_equal 200, request('/metrics', bearer:@password).status
    assert_equal 403, request('/metrics').status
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
    refute info.key?('tls_handshakes_rejected')
    refute info.key?('countries')
    assert_equal ["hosts:#{@owned['id']}"],info['hosts'].keys
    assert_equal 1,info['hosts'].values.first['client_errors']
    assert_equal 1,info.dig('traffic','client_errors')
    assert_equal 0,info.dig('traffic','server_errors')
    assert_equal 1.0 / 30,info.dig('traffic','requests_per_second')
    rest = JSON.parse(request('/monitoring/live',user:@admin).body)
    assert_equal 8,rest.dig('nginx','active')
    assert_equal 0, rest['tls_handshakes_rejected']
    assert_equal({'tls_rejected'=>0, 'unassigned_http'=>0, 'host_4xx'=>1, 'host_5xx'=>0}, rest.dig('countries','ZZ'))
    assert_includes @monitor.prometheus, "youshallnotpass_tls_handshakes_rejected_total 0\n"
    assert_equal 1,rest.dig('traffic','server_errors')
    assert_equal 20.0 / 30,rest.dig('traffic','bytes_per_second')
    assert_equal 200.0 / 30,rest.dig("traffic","received_per_second")
    Store.save('hosts',@owned.merge('manager_ids'=>[]))
    assert_equal 403,request('/monitoring/live',user:@manager).status
  end

  def test_admin_dashboard_reads_current_service_ids_without_decoding_configuration
    # Disabled services keep their zero-valued dashboard rows. A committed
    # addition or removal must be visible even before another sampler pass.
    host = Store.save('hosts', 'name'=>'idle', 'enabled'=>false)
    read = Store.method(:all)
    Store.stub(:all, ->(kind) { refute_includes %w[hosts streams], kind; read.call(kind) }) do
      assert_equal ["hosts:#{@owned['id']}"], @monitor.dashboard(@manager, now:@now)[:hosts].keys
      Store.save('hosts', @owned.merge('manager_ids'=>[]))
      assert_empty @monitor.dashboard(@manager, now:@now)[:hosts]
      scopes = @monitor.dashboard(@admin, now:@now)[:hosts].keys
      assert_equal ["hosts:#{@owned['id']}", "hosts:#{host['id']}", 'default'], scopes
      Store.delete('hosts', host['id'])
      refute_includes @monitor.dashboard(@admin, now:@now)[:hosts].keys, "hosts:#{host['id']}"
    end
  end

  def test_certificate_metrics_are_cached_and_expiry_is_live
    now = Time.now.to_i
    row = Store.save('certificates', 'name'=>"A\"b\nc", 'status'=>'ready', 'valid_from'=>now-86400, 'expires_at'=>now+43200)
    label = 'certificate_id="' + row['id'].to_s + '",certificate_name="A\"b\nc"'
    body = @monitor.prometheus(now: now)
    assert_includes body, "certificate_validity_days{#{label}} 1.5\n"
    assert_includes body, "certificate_remaining_days{#{label}} 0.5\n"
    assert_includes body, "certificate_status{#{label},status=\"ready\"} 1\n"
    read = Store.method(:all)
    body = Store.stub(:all, ->(kind) { refute_equal 'certificates', kind; read.call(kind) }) { @monitor.prometheus(now: now+86400) }
    assert_includes body, "certificate_remaining_days{#{label}} -0.5\n"
    assert_includes body, 'status="expired"'
    Store.save('certificates', row.slice('id', 'name').merge('status'=>'pending', 'deferred'=>true))
    assert_includes @monitor.prometheus, 'status="queued"'
    refute_includes @monitor.prometheus, "certificate_remaining_days{#{label}}"
    Store.delete('certificates', row['id'])
    refute_includes @monitor.prometheus, label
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

  def test_unassigned_responses_are_separate_and_admin_only
    assert_includes @monitor.prometheus(now:@now), "youshallnotpass_unassigned_http_requests_total 0\n"
    @now += 30
    [101, 200, 307, 444, 503].each { |code| add('default', code) }
    add('admin', 404)
    @monitor.sample(now:@now)
    text = @monitor.prometheus(now:@now)
    assert_includes text, "youshallnotpass_unassigned_http_requests_total 5\n"
    assert_includes text, "youshallnotpass_unassigned_http_response_bytes_total 50\n"
    Monitoring::STATUS_CLASSES.each do |label|
      assert_includes text, "youshallnotpass_unassigned_http_responses_total{status_class=\"#{label}\"} 1\n"
    end
    assert_includes text, "youshallnotpass_http_requests_total 2\n"
    data = @monitor.dashboard(@admin, now:@now)
    assert_equal 0, data[:traffic][:requests_per_second]
    assert_equal [5,1,1,1,1,1,500,50], data[:hosts]['default'].values
    refute @monitor.dashboard(@manager, now:@now)[:hosts].key?('default')
    @monitor.sample(now:@now+30)
    assert_equal 0, @monitor.dashboard(@admin, now:@now+30)[:hosts]['default'][:requests]
    assert_includes @monitor.prometheus(now:@now+30), "youshallnotpass_unassigned_http_requests_total 5\n"
  end

  def test_batched_counts_cover_every_class_and_host
    idle = Store.save('hosts', 'enabled'=>false, 'name'=>'idle.example')
    Logbook.refresh_servers
    [101, 200, 307, 401, 599].each { |code| add("hosts:#{@owned['id']}", code) }
    @monitor.sample(now:@now+29)
    assert_includes @monitor.prometheus(now:@now+29), "youshallnotpass_http_requests_total 2\n"
    @monitor.sample(now:@now+30)
    text = @monitor.prometheus(now:@now+30)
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
    @monitor.sample(now:@now+31)
    assert_equal 10, @monitor.dashboard(@admin,now:@now+31)[:traffic][:window_seconds]
    [0,61].each { |i| assert_raises(ArgumentError) { Access.validate_settings!('log_interval'=>i) } }
  end

  def test_healthy_probes_are_spaced_out_but_logs_and_recovery_stay_responsive
    Store.save('settings', Store.settings.merge('log_interval'=>1))
    Logbook.refresh_servers
    add("hosts:#{@owned['id']}", 200)
    @probe.read = nil
    [1, 2, 3, 4].each do |offset|
      @monitor.sample(now: @now + offset)
      assert_equal [@now, @engine], @monitor.latest(@now + offset)
    end
    assert_equal 3, @traffic.totals[:requests]
    @monitor.sample(now: @now + 5)
    assert_equal [@now + 5, nil], @monitor.latest(@now + 5)
    @probe.read = @engine
    @monitor.sample(now: @now + 6)
    assert_equal [@now + 6, @engine], @monitor.latest(@now + 6)
    @monitor.sample(now: @now - 1)
    assert_equal [@now - 1, @engine], @monitor.latest(@now - 1)
  end

  def test_sampler_sleeps_until_the_next_probe_or_log_read
    Time.stub(:now, Time.at(@now)) { assert_equal 5, @monitor.send(:next_delay) }
    Store.save('settings', Store.settings.merge('log_interval'=>2))
    Logbook.refresh_servers
    @monitor.sample(now: @now)
    Time.stub(:now, Time.at(@now)) { assert_equal 2, @monitor.send(:next_delay) }
    @monitor.sample(now: @now + 2)
    Time.stub(:now, Time.at(@now + 2)) { assert_equal 2, @monitor.send(:next_delay) }
    @probe.read = nil
    @monitor.sample(now: @now + 5)
    Time.stub(:now, Time.at(@now + 5)) { assert_equal 1, @monitor.send(:next_delay) }
  end

  def test_access_search_precedes_page_limit_and_respects_scope_and_ip_on_every_request
    owned = "hosts:#{@owned['id']}"
    other = "streams:#{@other['id']}"
    AccessArchive.setup
    AccessArchive.configure([owned, other], startup:true)
    row = {'scope'=>owned, 'ip'=>'192.0.2.1', 'status'=>502, 'method'=>'GET', 'bytes'=>10, 'url'=>'https://private.site/api'}
    [@now, @now - 86_400].each do |at|
      event = row.merge('at'=>at)
      AccessArchive.append(event)
      AccessArchive.append(event.merge('scope'=>other))
      AccessArchive.append(event.merge('ip'=>'192.0.2.2'))
      501.times { AccessArchive.append(event.merge('status'=>200)) }
    end
    AccessArchive.flush
    AccessArchive.rotate
    url = '/logs?log=access&ip=192.0.2.1&search=ZZ+%2Fapi+5xx%7C404'
    page = request(url, user:@manager)
    assert_equal 200, page.status
    assert_includes page.body, 'name="search" value="ZZ /api 5xx|404"'
    assert_equal 1, page.body.scan('192.0.2.1 GET 502').size
    refute_includes page.body, 'other.site'
    current = JSON.parse(request("#{url}&format=lines", user:@manager).body)
    assert_equal 1, current.size
    assert_includes current.first.last, 'private.site ZZ 192.0.2.1 GET 502'
    archive = JSON.parse(request("#{url}&format=history", user:@manager).body)
    assert_equal [current.first.last.sub(Time.at(@now).utc.iso8601, Time.at(@now - 86_400).utc.iso8601)], archive['lines']
    %w[lines history].each do |format|
      assert_equal 403, request("#{url}&format=#{format}&scope=#{other}", user:@manager).status
    end
    assert_equal 422, request("/logs?log=access&search=#{'a' * 257}", user:@manager).status
    refute_includes request('/logs?log=login_logs', user:@manager).body, 'id="log-search"'
  end

  def test_client_protocol_links_filter_exactly_and_keep_scope_and_ip
    scope = "hosts:#{@owned['id']}"
    AccessArchive.setup
    AccessArchive.configure([scope], startup:true)
    protocols = %w[http https http2 http3]
    protocols.each do |protocol|
      AccessArchive.append('at'=>@now, 'scope'=>scope, 'ip'=>'192.0.2.1', 'status'=>200,
                           'method'=>'GET', 'bytes'=>10, 'scheme'=>protocol)
    end
    AccessArchive.flush
    url = "/logs?log=access&scope=hosts%3A#{@owned['id']}&ip=192.0.2.1"
    page = request(url, user:@manager)
    assert_includes page.body, 'aria-label="Client protocol"'
    assert_includes page.body, 'aria-label="HTTP-01 source"'
    %w[acme-ruby acme-passthrough acme-missing].each do |source|
      link = "#{url}&search=#{source}"
      assert_includes page.body, %(href="/logs?#{Rack::Utils.escape_html(link.split('?').last)}">#{source}</a>)
    end
    protocols.each do |protocol|
      link = "#{url}&search=#{protocol}"
      assert_includes page.body, %(href="/logs?#{Rack::Utils.escape_html(link.split('?').last)}">#{protocol}</a>)
      lines = JSON.parse(request("#{link}&format=lines", user:@manager).body)
      assert_equal [protocol], lines.map { |_, text| text.split[1] }
    end
    refute_includes request('/logs?log=login_logs', user:@manager).body, 'aria-label="Client protocol"'
  end

  def test_private_process_logs
    %w[ruby_management ruby_public ruby_relay].each do |kind|
      Logbook.event(kind, 'Test event')
      url = "/logs?log=#{kind}&format=lines"
      assert_equal 403, request(url,user:@manager).status
      assert_equal 403, request("/logs?log=#{kind}&format=history",user:@manager).status
      assert_equal File.readlines(LogFiles.active(kind)).last, JSON.parse(request(url,user:@admin).body).last.last
    end
    assert_equal 403, request('/logs?log=errors&format=lines',user:@manager).status
  end

  def test_process_gauges_survive_a_failed_status_probe_but_expire
    @probe.read = nil
    @monitor.instance_variable_set(:@pid, Process.pid)
    @monitor.instance_variable_set(:@resources, ResourceStats.new)
    stats = StreamStats.new
    stats.pid = Process.pid
    @monitor.instance_variable_set(:@streams, stats)
    2.times { @monitor.sample(now: @now) }
    body = @monitor.prometheus(now: @now)
    assert_includes body, "angie_up 0\n"
    assert_includes body, 'youshallnotpass_ruby_management_cpu_percent'
    assert_includes body, 'youshallnotpass_ruby_relay_cpu_percent'
    assert_includes body, 'youshallnotpass_ruby_relay_rss_bytes'
    stats.disconnect
    @monitor.sample(now: @now)
    refute_includes @monitor.prometheus(now: @now), 'youshallnotpass_ruby_relay_'
    assert_includes body, 'youshallnotpass_angie_rss_bytes'
    refute_includes @monitor.prometheus(now: @now + 7), 'youshallnotpass_angie_rss_bytes'
  end

  def test_missing_and_stale_probes_never_fabricate_zero_traffic
    assert_equal [@now, @engine], @monitor.latest(@now + 6)
    assert_nil @monitor.latest(@now + 7).last
    stale = @monitor.prometheus(now:@now+10)
    assert_includes stale,"angie_up 0\n"
    assert_includes stale,"youshallnotpass_access_log_up 0\n"
    refute_includes stale, "angie_connections_active"
    refute_includes stale,'youshallnotpass_http_requests_total'
    @probe.read = nil
    @monitor.sample(now:@now+5)
    info = @monitor.dashboard(@admin,now:@now+5)
    assert_equal({up:false},info[:nginx])
    assert_equal 250,info[:traffic][:average_ms]
  end
end
