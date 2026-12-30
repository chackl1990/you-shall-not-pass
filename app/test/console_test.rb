require_relative 'helper'
require_relative '../lib/app'
require_relative 'portal_client'
require_relative 'login_form_client'
require 'rack/mock'

class ConsoleTest < GateTest
  include PortalClient
  include LoginFormClient

  IP = '192.0.2.1'

  def setup
    super
    Gate.setup
    @app = Rack::MockRequest.new(App.new)
    @owner = Store.save('users', 'username'=>'manager', 'enabled'=>true)
    @secret_list = Store.save('user_lists', 'name'=>'Accounting','enabled'=>true,'type'=>'local')
    @member = Store.save('members','username'=>'desk','enabled'=>true,'list_id'=>@secret_list['id'])
    @service = Store.save('streams','enabled'=>true,'user_list_ids'=>[@secret_list['id']],
                          'manager_ids'=>[@owner['id']],'login'=>'gui','name'=>'Private label')
    @scope = "streams:#{@service['id']}"
  end

  def request(verb,path,scope: 'admin',token:nil,ip: IP,params:{},csrf:true)
    if scope != 'admin'
      return portal_request(verb, path, scope:scope, token:token, ip:ip, params:params, csrf:csrf)
    end
    cookie = "__Host-s_#{Identity.digest(scope)[0,12]}=#{token}; __Host-csrf=#{'a'*64}"
    params['_csrf']='a'*64 if csrf && verb=='POST'
    @app.request(verb,"https://portal.test#{path}",'HTTP_X_GATE_SCOPE'=>scope,
                 'HTTP_X_GATE_IP'=>ip,'HTTP_COOKIE'=>cookie,params:params)
  end

  def confirmed_post(path, token:, params:)
    request('POST',path,token:token,params:params.merge('_confirmation'=>action_proof(token,path)))
  end

  def test_probe_only_offers_current_issuers_linked_to_the_leaf
    leaf, = Certificates.send(:generate, ['camera.internal'], internal:true)
    root, signer = Certificates.send(:authority)
    other, = Certificates.send(:generate, [], ca:true)
    chain = UpstreamProbe.describe_chain([leaf, other], [leaf, root], 'System trust')
    assert_equal ['Server certificate','Root CA','Additional certificate'], chain.map { |c| c[:role] }
    assert_equal ['Server','System trust','Server'], chain.map { |c| c[:source] }
    assert_equal [root.to_pem], chain.filter_map { |c| c[:pem] }
    assert_equal Digest::SHA256.hexdigest(root.to_der), chain[1][:fingerprint]
    assert_empty UpstreamProbe.describe_chain([leaf], [leaf], 'System trust').filter_map { |c| c[:pem] }
    assert_empty UpstreamProbe.describe_chain([leaf,other], [leaf,other], 'System trust').filter_map { |c| c[:pem] }
    root.not_after = Time.now - 1
    root.sign(signer, OpenSSL::Digest::SHA256.new)
    assert_empty UpstreamProbe.describe_chain([leaf,root], [leaf,root], 'System trust').filter_map { |c| c[:pem] }
  end

  def test_probe_separates_plain_http_and_invalid_websocket_paths
    input = {'target'=>'127.0.0.1','port'=>'80','scheme'=>'http','domain'=>'example.test'}
    ['https://other.test/', '/ws?token=value', "/ws\r\nHost: other", '/../socket'].each do |bad|
      assert_equal 'invalid_websocket_path', UpstreamProbe.run(input.merge('websocket_path'=>bad))[:reason]
    end
    UpstreamProbe.stub(:tcp_probe, ->(path, websocket:, **) {
      {protocol:{confirmed:true,status:websocket ? 101 : 200}}
    }) do
      protocols = UpstreamProbe.run(input)[:protocols]
      assert_equal 200, protocols['1.1'][:status]
      assert_equal 101, protocols['ws'][:status]
      %w[2 3].each { |version| assert_equal 'requires_https', protocols[version][:reason] }
    end
  end

  def test_access_entry_preview_requires_admin_and_does_not_save
    path = '/lists/check-entries'
    admin = Store.save('users','username'=>'operator','enabled'=>true,'admin'=>true)
    token = Identity.issue('admin',Store.settings,admin)
    manager = Identity.issue('admin',Store.settings,@owner)
    count = Store.all('lists').size
    assert_equal 405, request('GET',path,token:token).status
    assert_equal 403, request('POST',path,token:manager).status
    assert_equal 403, request('POST',path,token:token,csrf:false).status
    valid = '2001:db8::/32, 192.0.2.1-192.0.2.9 office.example.org'
    assert JSON.parse(request('POST',path,token:token,params:{'entries'=>valid}).body)['valid']
    assert_equal 3, JSON.parse(request('POST',path,token:token,params:{'entries'=>valid+' 192.0.2.9/99'}).body)['invalid']
    assert_equal count, Store.all('lists').size
  end

  def test_probe_is_post_only_and_admin_only
    path = '/hosts/test-upstream'
    admin = Store.save('users','username'=>'operator','enabled'=>true,'admin'=>true)
    token = Identity.issue('admin',Store.settings,admin)
    manager = Identity.issue('admin',Store.settings,@owner)
    assert_equal 405, request('GET',path,token:token).status
    assert_equal 403, request('POST',path,token:manager).status
    assert_equal 403, request('POST',path,token:token,csrf:false).status
    assert_equal 'invalid_destination_or_ca', JSON.parse(request('POST',path,token:token).body)['reason']
  end

  def test_confirmation_is_single_use_and_limited_to_the_submitted_action
    admin = Store.save('users','username'=>'operator','enabled'=>true,'admin'=>true,'password_hash'=>action_hash)
    token = Identity.issue('admin',Store.settings,admin)
    Identity.identities.update(confirmed_until:Time.now.to_i + 300) # Legacy login
    assert_equal 404, request('GET','/confirm',token:token).status
    path = '/lists'
    input = {'name'=>'Team', 'type'=>'ip', 'entries'=>'192.0.2.1'}
    submit = ->(proof) { request('POST',path,token:token,params:input.merge('_confirmation'=>proof)) }
    Proxy.stub(:apply,true) do
      assert_equal 422, request('POST',path,token:token,params:input.dup).status
      assert_equal 403, submit.call(action_proof(token,'/settings')).status
      assert_equal 403, submit.call(action_proof(token,path,'delete')).status
      assert_empty Store.all('lists')
      proof = action_proof(token,path)
      assert_equal 303, submit.call(proof).status
      input['name'] = 'Another team'
      assert_equal 422, submit.call(proof).status
      assert_equal 422, request('POST',path,token:token,params:input.dup).status
      assert_equal 1, Store.all('lists').size
      assert_equal 303, submit.call(action_proof(token,path)).status
    end
  end

  def test_confirmation_needs_fresh_totp_and_never_grants_another_save
    ip = '192.0.2.203' # Isolate the intentional replay cooldown.
    secret = Totp.random
    admin = Store.save('users','username'=>'operator','enabled'=>true,'admin'=>true,
                       'password_hash'=>action_hash,'totp_secret'=>Store.encrypt(secret))
    token = Identity.issue('admin',Store.settings,admin)
    path = '/lists'
    input = {'name'=>'Team', 'type'=>'ip', 'entries'=>'192.0.2.1'}
    code = Totp.new(secret).now
    submit = lambda do
      proof = action_proof(token, path, ip:ip, code:code)
      request('POST',path,token:token,ip:ip,params:input.merge('_confirmation'=>proof))
    end
    Proxy.stub(:apply,true) do
      assert_equal 303, submit.call.status
      input['name'] = 'Another team'
      assert_equal 422, submit.call.status
      assert_equal 1, Store.all('lists').size
    end
  end

  def login_challenge(ip: IP, scope: 'admin')
    login = scope == 'admin' ? '/login' : '/_gate/login'
    challenge = scope == 'admin' ? '/login/challenge' : '/_gate/challenge'
    page = request('GET', login, scope:scope, ip:ip)
    params = {'operation'=>login, '_form'=>login_form_token(page)}
    request('POST', challenge, scope:scope, ip:ip, params:params)
  end

  def test_stale_session_cannot_change_resources_or_access_lists
    admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    manager = Identity.issue('admin', Store.settings, @owner)
    Identity.identities.update(confirmed_until:Time.now.to_i - 1)
    stream = "/streams/#{@service['id']}"
    refute_includes request('GET','/lists/new',token:token).body, 'href="/confirm"'
    assert_includes request('GET',stream,token:manager).body, 'id="credential-dialog"'
    host = Store.save('hosts','type'=>'proxy','domains'=>['test.example'],'target'=>'old.test')
    path = "/hosts/#{host['id']}"
    Proxy.stub(:apply,true) do
      assert_equal 422, request('POST',path,token:token,params:{'advanced'=>'return 403;'}).status
      assert_equal 422, request('POST',stream,token:token,params:{'login'=>'none'}).status
      assert_equal 422, request('POST',stream,token:manager,params:{'target'=>'other.test'}).status
      assert_equal 422, request('POST','/lists',token:token,params:{'type'=>'ip','name'=>'Blocked'}).status
      assert_equal 422, request('POST',path+'/delete',token:token).status
      assert_equal host, Store.get('hosts',host['id'])
      assert_equal @service, Store.get('streams',@service['id'])
      assert_empty Store.all('revisions')
      assert_empty Store.all('lists')
    end
  end

  def test_security_settings_and_delay_limits
    admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    page = request('GET','/settings',token:token)
    assert_equal 200, page.status
    assert_includes page.body, 'Landlock enforcement'
    assert_match(/id="f-login_delay"[^>]+min="2" max="60"[^>]+value="5"/, page.body)
    assert_includes page.body, 'Protected (default)'
    changes = {'id'=>1}
    [1,61,'5',2.5].each do |bad|
      assert_raises(ArgumentError, Sequel::DatabaseError) { Management.save('settings', changes.merge('login_delay'=>bad), admin) }
    end
    assert_raises(ArgumentError, Sequel::DatabaseError) { Management.save('settings', changes.merge('landlock_mode'=>'other'),admin) }
    assert_raises(Management::Forbidden, Sequel::DatabaseError) { Management.save('settings', changes.merge('login_delay'=>2),@owner) }
    Proxy.stub(:apply, true) do
      Management.save('settings', changes.merge('login_delay'=>2),admin)
      assert_equal 2, Store.settings.fetch('login_delay')
      Isolation.stub(:overridden?, false) do
        Isolation.stub(:save, ->(mode, dir) { assert_equal ['strict',@tmp], [mode, dir] }) do
          Management.save('settings', changes.merge('landlock_mode'=>'strict'), admin)
        end
      end
      refute Store.settings.key?('landlock_mode')
    end
  end

  def test_angie_performance_settings_are_admin_only_and_persist
    admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    manager_token = Identity.issue('admin', Store.settings, @owner)
    page = request('GET','/settings',token:token)
    assert_equal 200, page.status
    assert_includes page.body, 'Low Memory (1 worker)'
    assert_match(/id="f-worker_count"[^>]+min="1" max="8"/, page.body)
    assert_includes page.body, 'Native Angie monitoring counters'
    assert_equal 403, request('GET','/settings',token:manager_token).status
    changes = {'id'=>1,'worker_mode'=>'low_memory','worker_count'=>1,'native_metrics'=>false,
               'quic_gso'=>true,'tls_session_cache'=>true}
    assert_raises(Management::Forbidden, Sequel::DatabaseError) { Management.save('settings', changes, @owner) }
    Proxy.stub(:apply, true) do
      Management.save('settings', changes, admin)
      assert_equal 1, Proxy.workers(Store.settings)
      refute Proxy.native_monitoring?(Store.settings)
      assert Store.settings['quic_gso']
      assert_raises(Proxy::ConfigError, Sequel::DatabaseError) { Management.save('settings', changes.merge('worker_count'=>9), admin) }
      assert_equal 1, Store.settings['worker_count']
    end
  end

  def test_login_cooldown_does_not_consume_a_slot_or_cross_scopes
    ip = '192.0.2.234'
    scope = 'hosts:7283'
    handler = Class.new do
      include AuthRoutes
      def initialize(scope, ip)
        @scope, @ip = scope, ip
      end
      def sleep(*) = raise('worker blocked')
    end
    portal = handler.new(scope, ip)
    assert_equal 5, portal.with_auth_slot(AuthRoutes::BASIC_SLOTS, false) { portal.login_delay }
    assert_empty AuthRoutes::BASIC_SLOTS
    assert_equal 5, portal.login_wait
    refute portal.basic_sign_in('unused', 'unused')
    assert_nil handler.new('admin', ip).login_wait
    assert_nil handler.new('hosts:7284', ip).login_wait
    assert_nil handler.new(scope, '192.0.2.235').login_wait
    admin = handler.new('admin', ip)
    form = login_form_token(request('GET','/login', ip:ip))
    challenge = request('POST','/login/challenge', ip:ip, params:{'operation'=>'/login', '_form'=>form})
    assert_equal 200, challenge.status
    envelope = seal_form_fields(JSON.parse(challenge.body), password:'test-password')
    admin.login_delay
    params = {'username'=>'operator', '_form'=>form, '_sealed'=>JSON.generate(envelope)}
    response = request('POST','/login', ip:ip, params:params)
    assert_equal 429, response.status
    assert_equal '5', response['retry-after']
    api = @app.post('https://portal.test/api/v1/tokens', 'HTTP_X_GATE_SCOPE'=>'admin','HTTP_X_GATE_IP'=>ip)
    assert_equal 429, api.status
    assert_equal '5', api['retry-after']
    limits = AuthRoutes::FormLimits.new
    Process.stub(:clock_gettime, 123.0) { limits.cooldown(scope, ip, 2) }
    Process.stub(:clock_gettime, 124.8) { assert_equal 1, limits.cooldown(scope, ip) }
    Process.stub(:clock_gettime, 125.0) { assert_nil limits.cooldown(scope, ip) }
  end

  def test_management_listener_rejects_public_scopes_and_checks
    host = Store.save('hosts', 'enabled'=>true, 'login'=>'gui')
    [@scope, "hosts:#{host['id']}", 'global'].each do |scope|
      env = {'HTTP_X_GATE_SCOPE'=>scope, 'HTTP_X_GATE_IP'=>IP}
      assert_equal 403, @app.get('https://portal.test/_gate/login', env).status
      assert_equal 403, @app.get('https://portal.test/_gate/check', env.merge('HTTP_X_GATE_CHECK'=>'1')).status
    end
    env = {'HTTP_X_GATE_SCOPE'=>'admin', 'HTTP_X_GATE_IP'=>IP, 'HTTP_X_GATE_CHECK'=>'1'}
    assert_equal 403, @app.get('https://portal.test/_gate/check', env).status
  end

  def test_list_counts_change_without_caching_member_rows_or_permissions
    admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    Store.save('user_lists', 'name'=>'Empty', 'enabled'=>true, 'type'=>'local')
    Store.save('members', 'username'=>'other', 'list_id'=>@secret_list['id'])
    page = request('GET','/user_lists',token:token)
    assert_includes page.body, 'local · 2 members'
    assert_includes page.body, 'local · 0 members'
    Store.delete('members', @member['id'])
    assert_includes request('GET','/user_lists',token:token).body, 'local · 1 members'
    Store.save('users', admin.merge('enabled'=>false))
    refute_includes request('GET','/user_lists',token:token).body, 'Accounting'
  end

  def test_dashboard_after_login_renders_utf8_traffic
    admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    Store.db[:http_hours].insert(at:Time.now.to_i / 3600 * 3600, scope:@scope,
                                 requests:7, client_errors:2, server_errors:1, bytes:32, received:1572864)
    response = request('GET','/',token:token)
    assert_equal 200, response.status
    assert_includes response['content-type'], 'charset=utf-8'
    assert_includes response.body, '1.50 MiB received'
    assert_includes response.body, '7 requests · 2 × 4xx · 1 × 5xx'
  end

  def test_host_history_and_traffic_follow_management_assignments
    host = Store.save('hosts', 'name'=>'Visible <host>', 'manager_ids'=>[@owner['id']])
    other = Store.save('hosts', 'name'=>'alpha hidden host')
    token = Identity.issue('admin', Store.settings, @owner)
    now = Time.now.to_i / 3600 * 3600
    [host, other].each do |item|
      [now, now - 3600].each do |at|
        Store.db[:http_hours].insert(at:at, scope:"hosts:#{item['id']}", requests:3, client_errors:1,
                                     server_errors:0, bytes:2048, received:1048576)
      end
    end
    %w[day week].each do |period|
      response = request('GET', "/monitoring/history?period=#{period}", token:token)
      assert_equal 200, response.status
      assert_includes response.body, 'Angie · HTTP history without Management Console'
      refute_includes response.body, 'alpha hidden host'
      refute_match %r{</a>\s*<span class="text-secondary">}, response.body
      %w[requests sent received].each do |key|
        assert_equal (period == 'day' ? 24 : 7), response.body.scan(%(aria-controls="host-#{key}-report")).size
      end
      requests, sent, received = response.body.split(/id="host-(?:requests|sent|received)-heading"/).drop(1)
      [requests, sent, received].each do |chart|
        refute_includes chart, 'href="/hosts/'
        refute_includes chart, 'status-dot'
        assert_includes chart, 'data-detail="Visible &lt;host&gt; · '
      end
      assert_includes sent, 'HTTP traffic by host Sent'
      assert_includes received, 'HTTP traffic by host Received'
      # The two samples share a UTC day except in the first hour after midnight.
      samples = period == 'week' && Time.at(now).utc.hour.positive? ? 2 : 1
      assert_includes sent, "#{2 * samples}.0 KiB sent"
      refute_includes sent, ' received'
      assert_includes received, "#{samples}.0 MiB received"
      refute_includes received, ' sent'
    end
    admin = Store.save('users', 'username'=>'chart-admin', 'admin'=>true, 'enabled'=>true)
    body = request('GET', '/monitoring/history', token: Identity.issue('admin', Store.settings, admin)).body
    colors = body.scan(/background-color:(hsl[^;]+);width:72%;max-width:70px;height:50[.]0%/)
    assert_equal 2, colors.uniq.size
    assert_equal colors.first(4), colors.last(4)
    assert_equal 12, colors.size
    assert_equal ['alpha hidden host', 'Visible &lt;host&gt;'], body.scan(/data-detail="([^"]+?) · /).flatten.uniq
  end

  def test_sidebar_versions_for_managers_and_admins
    admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    [@owner,admin].each do |actor|
      token = Identity.issue('admin',Store.settings,actor)
      %w[1.30.0 1.30.1].each do |version|
        RuntimePatch.stub(:angie_version, version) do
          body = request('GET','/',token:token).body
          assert_includes body, '<dl class="sidebar-versions"'
          assert_includes body, "<dt>YouShallNotPass</dt><dd>#{Updates.sidebar_version}</dd>"
          assert_includes body, "<dt>Ruby</dt><dd>#{RUBY_VERSION}</dd>"
          assert_includes body, "<dt>Angie</dt><dd>#{version}</dd>"
        end
      end
    end
  end

  def test_template_syntax_error_keeps_backtrace_private
    token = Identity.issue('admin', Store.settings, @owner)
    response = nil
    App::FILE_LOCK.synchronize { App::FILES.clear }
    capture_io do
      ERB.stub(:new, ->(*args) { raise SyntaxError, '(erb):133: private detail' }) do
        response = request('GET','/',token:token)
      end
    end
    assert_equal 500, response.status
    assert_equal({'error'=>'Request failed'}, JSON.parse(response.body))
  end

  def test_import_visibility_and_backup_fallback
    admin = Store.save('users', 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    original = ENV['NPM_DIR']
    ENV['NPM_DIR'] = File.join(@tmp, 'missing')
    refute_includes request('GET','/',token:token).body, 'href="/migration"'
    assert_equal 404, request('GET','/migration',token:token).status
    Dir.mkdir(ENV['NPM_DIR'])
    assert_includes request('GET','/',token:token).body, 'href="/migration"'
    File.symlink(@tmp, File.join(@tmp,'backups'))
    response = request('GET','/backups',token:token)
    assert_equal 200, response.status
    assert_includes response.body, 'Backup storage unavailable'
    refute_includes response.body, 'Create backup'
  ensure
    ENV['NPM_DIR'] = original
  end

  def test_source_audit_ids_have_explicit_labels_in_text_log
    admin = Store.save('users', 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    Store.save('audit', 'at'=>Time.now.to_i, 'scope'=>'admin', 'actor'=>'NPM user #3',
               'action'=>'NPM update proxy-host #7', 'npm_audit_id'=>20)
    body = request('GET','/logs?log=audit',token:Identity.issue('admin',Store.settings,admin)).body
    assert_includes body, '<pre id="log-text"'
    assert_includes body, 'Source ID 7  User ID 3  NPM user  NPM update proxy-host'
    refute_includes body, '<table'
  end

  def test_unassigned_log_reason_filters_only_for_administrators
    admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    Logbook.refresh_servers(startup:true)
    %w[invalid_request unassigned_host].each do |reason|
      RamEvents.record({'scope'=>'default','ip'=>'192.0.2.1','method'=>'GET','status'=>444,
                        'bytes'=>0,'scheme'=>'http','source'=>'angie','block'=>reason}, Time.now.to_i)
    end
    AccessArchive.flush
    path = '/logs?log=default&search=reason%3Dinvalid_request'
    response = request('GET',path,token:token)
    assert_equal 200, response.status
    assert_includes response.body, 'aria-label="Block reason"'
    assert_includes response.body, 'reason=invalid_request'
    lines = JSON.parse(request('GET',path + '&format=lines',token:token).body)
    assert_equal 1, lines.size
    assert_includes lines.first.last, 'reason=invalid_request'
    manager = Identity.issue('admin', Store.settings, @owner)
    assert_equal 403, request('GET',path + '&format=lines',token:manager).status
  end

  def test_host_editor_and_legacy_revision_restore_upstream_version
    admin = Store.save('users', 'password_hash'=>action_hash, 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    original = Store.save('hosts', 'domains'=>['app.test'], 'type'=>'proxy', 'scheme'=>'https',
                           'target'=>'backend.test', 'port'=>443, 'websockets'=>true, 'enabled'=>false)
    path = "/hosts/#{original['id']}"
    page = request('GET',path,token:token).body
    assert_includes page, 'name="upstream_http_version"'
    assert_includes page, '<option value="1.1" selected>HTTP/1.1 (default)</option>'
    assert_includes page, 'HTTP/3 (QUIC)'
    Proxy.stub(:apply,true) do
      params = {'type'=>'proxy','scheme'=>'https','domains'=>['app.test'],'force_ssl'=>'1','upstream_http_version'=>'3'}
      assert_equal 303, confirmed_post(path,token:token,params:params).status
      assert_equal '3', Store.get('hosts',original['id'])['upstream_http_version']
      revision = Store.all('revisions').last.fetch('id')
      assert_equal 303, confirmed_post("#{path}/rollback",token:token,params:{'revision'=>revision.to_s}).status
      restored = Store.get('hosts',original['id'])
      assert_equal '1.1', restored['upstream_http_version']
      assert restored['websockets']
    end
  end

  def test_availability_editor_and_maintenance_status
    admin = Store.save('users', 'password_hash'=>action_hash, 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    original = Store.save('hosts', 'domains'=>['availability.test'], 'type'=>'proxy',
                          'scheme'=>'http', 'target'=>'primary.test', 'port'=>80, 'enabled'=>true)
    path = "/hosts/#{original['id']}"
    page = request('GET',path,token:token).body
    assert_includes page, '>Availability</button>'
    assert_includes page, 'name="offline_action"'
    assert_includes page, 'name="maintenance_enabled"'
    params = {'type'=>'proxy','scheme'=>'http','domains'=>['availability.test'],'target'=>'primary.test',
              'port'=>'80','enabled'=>'1','maintenance_enabled'=>'1','maintenance_action'=>'html',
              'maintenance_html'=>'<h1>Maintenance</h1>', 'offline_action'=>'neutral'}
    Proxy.stub(:apply,true) do
      assert_equal 303, confirmed_post(path,token:token,params:params).status
      assert Store.get('hosts',original['id'])['maintenance_enabled']
      assert_includes request('GET','/hosts',token:token).body, '>Maintenance</span>'
      assert_includes request('GET',path,token:token).body, '&lt;h1&gt;Maintenance&lt;/h1&gt;'
      assert_equal 303, confirmed_post(path,token:token,params:params.merge('maintenance_enabled'=>'0')).status
      refute Store.get('hosts',original['id'])['maintenance_enabled']
    end
  end

  def test_gateway_error_page_editor
    admin = Store.save('users', 'password_hash'=>action_hash, 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    html = "<h1>Gateway error</h1>\n"
    assert_includes request('GET','/settings',token:token).body, '>Error pages</button>'
    host = Store.save('hosts', 'domains'=>['errors.test'], 'type'=>'dead', 'enabled'=>true)
    path = "/hosts/#{host['id']}"
    assert_includes request('GET',path,token:token).body, 'Use global settings'
    Proxy.stub(:apply,true) do
      assert_equal 303, confirmed_post('/settings',token:token,params:{'error_page_mode'=>'html','error_html'=>html}).status
      assert_equal html, Store.settings['error_html']
      assert_equal 422, confirmed_post('/settings',token:token,params:{'error_page_mode'=>'inherit'}).status
      assert_equal 303, confirmed_post(path,token:token,params:{'type'=>'dead','domains'=>['errors.test'],'enabled'=>'1',
                    'error_page_mode'=>'html','error_html'=>html}).status
      assert_equal html, Store.get('hosts',host['id'])['error_html']
      assert_includes request('GET',path,token:token).body, '&lt;h1&gt;Gateway error&lt;/h1&gt;'
    end
  end

  def test_request_buffering_in_general_is_admin_only_and_preserves_legacy_settings
    admin = Store.save('users', 'password_hash'=>action_hash, 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    manager = Identity.issue('admin', Store.settings, @owner)
    field = /<input [^>]*type="checkbox" name="proxy_request_buffering"[^>]*>/
    page = request('GET','/hosts/new',token:token).body
    general = page[%r{<section id="panel-0"[^>]*>.*?</section>}m]
    assert_equal 1, page.scan(field).size
    assert_includes general, 'Response buffering'
    assert_includes general, 'Request buffering (uploads)'
    refute_includes general[field], 'checked'
    host = Store.save('hosts', 'domains'=>['upload.test'], 'type'=>'proxy', 'manager_ids'=>[@owner['id']],
                      'scheme'=>'http', 'target'=>'primary.test', 'port'=>80, 'enabled'=>true)
    path = "/hosts/#{host['id']}"
    assert_includes request('GET',path,token:token).body[field], 'checked'
    manager_page = request('GET',path,token:manager)
    assert_equal 200, manager_page.status
    refute_match field, manager_page.body
    refute_match field, request('GET',"/streams/#{@service['id']}",token:token).body
    assert_raises(Management::Forbidden) do
      Management.save('hosts', {'id'=>host['id'],'proxy_request_buffering'=>false}, @owner)
    end
    params = {'type'=>'proxy','scheme'=>'http','domains'=>['upload.test'],'target'=>'primary.test',
              'port'=>'80','enabled'=>'1','manager_ids'=>[@owner['id'].to_s]}
    Proxy.stub(:apply,true) do
      [false,true].each do |buffer|
        data = params.merge('proxy_request_buffering'=>buffer ? '1' : '0')
        assert_equal 303, confirmed_post(path,token:token,params:data).status
        assert_equal buffer, Store.get('hosts',host['id'])['proxy_request_buffering']
        assert_equal buffer, request('GET',path,token:token).body[field].include?('checked')
      end
    end
  end

  def test_host_login_tab_places_full_login_exception_before_otp_exception
    admin = Store.save('users', 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    body = request('GET','/hosts/new',token:token).body
    login_panel = body.scan(/<section id="panel-\d+"[^>]*>.*?<\/section>/m).find do |panel|
      panel.include?('id="f-otp_bypass_ids"')
    end
    refute_nil login_panel
    assert_includes login_panel, 'id="f-bypass_ids"'
    assert_operator login_panel.index('id="f-bypass_ids"'), :<, login_panel.index('id="f-otp_bypass_ids"')
    assert_equal 1, body.scan('id="f-bypass_ids"').size

    stream = request('GET',"/streams/#{@service['id']}",token:token).body
    stream_login = stream.scan(/<section id="panel-\d+"[^>]*>.*?<\/section>/m).find do |panel|
      panel.include?('id="f-otp_bypass_ids"')
    end
    refute_nil stream_login
    refute_includes stream_login, 'id="f-bypass_ids"'
    assert_equal 1, stream.scan('id="f-bypass_ids"').size
  end

  def test_host_table_explains_type_and_authentication_in_separate_columns
    admin = Store.save('users', 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    Store.save('hosts', 'name'=>'Example', 'domains'=>['test.example/app', 'other.example'],
                        'type'=>'proxy', 'login'=>'none', 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    body = request('GET','/hosts',token:token).body
    assert_includes body, '<div>test.example/app</div><div>other.example</div>'
    assert_match(%r{<td>Proxy host</td>\s*<td>No authentication</td>}, body)
    refute_includes body, '>Details</th>'
    assert_includes request('GET','/streams',token:token).body, '>Details</th>'
  end

  def test_import_notice_disappears_on_enabled_service
    admin = Store.save('users', 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    item = Store.save('hosts', 'domains'=>['test.example'], 'type'=>'dead', 'enabled'=>false, 'npm_origin'=>'proxy_host #3')
    path = "/hosts/#{item['id']}"
    assert_includes request('GET',path,token:token).body, 'Imported from proxy_host ID 3'
    Store.save('hosts', item.merge('enabled'=>true))
    refute_includes request('GET',path,token:token).body, 'Imported from proxy_host ID 3'
  end

  def test_certificate_controls_require_admin_and_csrf
    manager = Identity.issue('admin', Store.settings, @owner)
    admin = Store.save('users', 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    %w[threshold check].each do |action|
      path = "/certificates/#{action}"
      assert_equal 403, request('POST', path, token:manager).status
      assert_equal 403, request('POST', path, token:token, csrf:false).status
      assert_equal 405, request('GET', path, token:token).status
      assert_equal 303, request('POST', path, token:token, params:{'renewal_divisor'=>'32'}).status
    end
    assert_equal 32, Certificates.renewal_divisor
    Store.save('settings', Store.settings.merge('renewal_divisor'=>7))
    assert_includes request('GET','/certificates',token:token).body, 'Current 1/7'
    assert_equal 422, request('POST','/certificates/threshold',token:token,params:{'renewal_divisor'=>'3'}).status
    assert_equal 7, Certificates.renewal_divisor
    assert_equal 303, request('POST','/certificates/threshold',token:token,params:{'renewal_divisor'=>'16'}).status
    assert_equal 16, Certificates.renewal_divisor
    assert_includes request('GET','/certificates',token:token).body, 'Manual certificate check queued'
  ensure
    Certificates::MANUAL_CHECK.clear
  end

  def test_external_http_test_requires_admin_post_csrf_and_explicit_consent
    previous = HttpDiagnostics.instance_variable_get(:@latest)
    path = '/certificates/http-test'
    manager = Identity.issue('admin', Store.settings, @owner)
    admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    fields = {'domain'=>'App.example.org', 'mode'=>'external', 'consent'=>'1'}
    calls = []
    HttpDiagnostics.stub(:external_test, ->(domain) { calls << domain; {outcome:'passed', message:'Diagnostic complete'} }) do
      assert_equal 403, request('POST', path, token:manager, params:fields.dup).status
      assert_equal 405, request('GET', path, token:token).status
      assert_equal 403, request('POST', path, token:token, csrf:false, params:fields.dup).status
      assert_equal 403, request('POST', path, token:token, params:fields.except('consent')).status
      assert_equal 403, request('POST', path+'?consent=1', token:token, params:fields.except('consent')).status
      %w[*.example.org 127.0.0.1 localhost app.internal http://example.org foo.example.org/a].each do |domain|
        assert_equal 422, request('POST', path, token:token, params:fields.merge('domain'=>domain)).status
      end
      assert_includes request('GET','/certificates',token:token).body, 'Privacy notice'
      assert_empty calls
      assert_equal 303, request('POST', path, token:token, params:fields.dup).status
      assert_includes request('GET','/',token:token).body, 'Diagnostic complete'
      assert_includes request('GET','/certificates',token:token).body, 'Diagnostic complete'
      refute_includes request('GET','/',token:manager).body, 'Diagnostic complete'
      assert_equal ['app.example.org'], calls
      refute Certificates.requests_enabled?
    end
  ensure
    HttpDiagnostics.instance_variable_set(:@latest, previous)
  end

  def test_only_admin_with_csrf_can_toggle_acme
    path = '/certificates/requests'
    token = Identity.issue('admin', Store.settings, @owner)
    params = {'enabled'=>'1'}
    assert_equal 403, request('POST', path, token:token, params:params.dup).status
    admin = Store.save('users', 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    assert_equal 403, request('POST', path, token:token, csrf:false, params:params.dup).status
    refute Certificates.requests_enabled?
    assert_equal 303, request('POST', path, token:token, params:params.dup).status
    assert Certificates.requests_enabled?
    assert_equal 303, request('POST', path, token:token).status
    refute Certificates.requests_enabled?
  end

  def test_management_head_preserves_redirect_and_drops_body
    response = request('HEAD','/')
    assert_equal 303, response.status
    assert_equal '/login', response['location']
    assert_equal '/login', request('GET','/_gate/login')['location']
    assert_equal '/login', request('GET','/_gate/verify')['location']
    assert_equal '/login', request('POST','/_gate/logout')['location']
    assert_equal 403, request('POST','/login',csrf:false).status
    assert_equal 403, request('POST','/login/challenge',csrf:false).status
    refute_equal 200, request('GET','/login',scope:@scope).status
    assert_empty response.body
  end

  def with_full_slots(*queues)
    queues.each { |queue| queue.max.times { queue.push(true, true) } }
    yield
  ensure
    queues.each(&:clear)
  end

  def test_form_challenges_share_their_own_sign_in_capacity_and_client_rate_limit
    admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    limits = AuthRoutes::MANAGEMENT
    with_full_slots(limits.sign_ins) do
      busy = login_challenge
      assert_equal 429, busy.status
      assert_equal '5', busy['retry-after']
    end
    assert_empty limits.challenges
    with_full_slots(limits.challenges) do
      busy = request('POST','/_gate/challenge',token:token,params:{'operation'=>'/users'})
      assert_equal 429, busy.status
      assert_equal '5', busy['retry-after']
    end
    client = '192.0.2.90'
    AuthRoutes::CHALLENGE_BURST.times do
      assert_equal 200, request('POST','/_gate/challenge',ip:client,token:token,params:{'operation'=>'/users'}).status
    end
    limited = login_challenge(ip:client)
    assert_equal 429, limited.status
    assert_equal '5', limited['retry-after']
    assert_equal 200, request('POST','/_gate/challenge',token:token,ip:'192.0.2.2',params:{'operation'=>'/users'}).status
    assert_equal 200, login_challenge(scope:@scope, ip:client).status
  end

  def test_public_limits_leave_management_available_and_basic_does_not_consume_form_slots
    client = '192.0.2.91'
    public_forms = AuthRoutes::PORTAL
    with_full_slots(AuthRoutes::BASIC_SLOTS) do
      assert_equal 200, login_challenge(scope:@scope, ip:client).status
      with_full_slots(public_forms.sign_ins) do
        assert_equal 429, login_challenge(scope:@scope, ip:client).status
        assert_empty public_forms.challenges
        with_full_slots(public_forms.challenges) do
          assert_equal 200, login_challenge(ip:client).status
        end
      end
    end
    assert_empty AuthRoutes::MANAGEMENT.sign_ins
    assert_empty AuthRoutes::MANAGEMENT.challenges
  end

  def test_public_challenge_window_does_not_spend_the_management_allowance
    client = '192.0.2.92'
    AuthRoutes::CHALLENGE_BURST.times { assert AuthRoutes::PORTAL.challenge_allowed?(client) }
    refute AuthRoutes::PORTAL.challenge_allowed?(client)
    assert_equal 200, login_challenge(ip:client).status
  end

  def test_access_log_url_fields_are_service_scoped_and_terms_are_admin_only
    admin = Store.save('users', 'password_hash'=>action_hash, 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, admin)
    @owner = Store.save('users', @owner.merge('password_hash'=>action_hash))
    manager = Identity.issue('admin', Store.settings, @owner)
    %w[hosts streams].each do |kind|
      page = request('GET', "/#{kind}/new", token:token).body
      assert_includes page, 'name="access_log_url"'
      assert_includes page, '<option value="sanitized" selected>'
      assert_includes page, 'name="access_log_paths"'
    end
    terms = {'access_log_redact_terms'=>"ticket.id\r\n voucher \n"}
    assert_includes request('GET', '/settings', token:token).body, 'name="access_log_redact_terms"'
    assert_equal 403, request('POST', '/settings', token:manager, params:terms.dup).status
    Proxy.stub(:apply, true) do
      assert_equal 303, confirmed_post('/settings', token:token, params:terms.dup).status
      assert_equal %w[ticket.id voucher], Store.settings['access_log_redact_terms']
      %w[.* /foo non%20literal ";return].each do |invalid|
        assert_equal 422, confirmed_post('/settings', token:token, params:{'access_log_redact_terms'=>invalid}).status
      end
      path = "/streams/#{@service['id']}"
      input = {'access_log_url'=>'allowlist', 'access_log_paths'=>"/health\r\n/Version/1.0", 'persist_access_log'=>'1',
               'access_log_redact_terms'=>'manager'}
      assert_equal 303, confirmed_post(path, token:manager, params:input.dup).status
      row = Store.get('streams', @service['id'])
      assert_equal 'allowlist', row['access_log_url']
      assert_equal %w[/health /Version/1.0], row['access_log_paths']
      refute row.key?('access_log_redact_terms')
      assert_equal %w[ticket.id voucher], Store.settings['access_log_redact_terms']
      assert_equal 422, confirmed_post(path, token:manager, params:input.merge('access_log_url'=>'all')).status
      ['', '/*', '/a?key=x', '/a/../b', '//a', '/$host', '/a%2fb', '/a;b', 'https://x.test'].each do |invalid|
        assert_equal 422, confirmed_post(path, token:manager, params:input.merge('access_log_paths'=>invalid)).status
      end
      assert_equal row, Store.get('streams', @service['id'])
    end
  end

  def test_hostname_restriction_requires_an_exact_working_name
    admin = Store.save('users', 'password_hash'=>action_hash, 'username'=>'admin', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin',Store.settings,admin)
    %w[admin.example.test *.example.test].each do |wrong|
      page = confirmed_post('/settings',token:token,params:{'management_domain'=>wrong})
      assert_equal 422, page.status
      assert_includes page.body, 'exact hostname'
      assert_nil Store.settings['management_domain']
    end
  end

  def test_management_and_application_assets_are_private
    %w[admin].push(@scope).each do |scope|
      path = scope == 'admin' ? '/login' : '/_gate/login'
      response = request('GET',path,scope:scope)
      assert_includes response.body, %(action="#{path}")
      refute_includes response.body, '/_gate/' if scope == 'admin'
      assert_equal 200, response.status
      refute_includes response.body, 'sidebar-versions'
      refute_match(/youshallnotpass|mark\.svg|icon\.svg|tabler|nginx|puma|ruby|private label|192\.0\.2\.1|Accounting|Europe\/Vienna/i,response.body)
      %w[mark.svg icon.svg tabler.min.js tabler.min.css certificates.js gate.js access.js gate.css stream.js].each do |asset|
        refute_equal 200, request('GET',"/_gate/#{asset}",scope:scope).status
      end
      App::PUBLIC_ASSETS.each do |asset|
        file = request('GET',scope == 'admin' ? "/login/#{asset}" : "/_gate/#{asset}",scope:scope)
        assert_equal 200, file.status
        assert_equal 'no-store', file['cache-control']
        refute_match(%r{youshallnotpass|tabler|nginx|puma|ruby|\bnrg\b|/v\d+|\d+\.\d+\.\d+|stream|private label|Accounting}i, file.body)
      end
    end
    refute_equal Certificates.paths(nil).first, Certificates.fallback_paths.first
    assert_equal 403, request('POST','/_gate/challenge',csrf:false).status
  end

  def test_branding_is_limited_to_the_authenticated_console
    token = Identity.issue('admin',Store.settings,@owner)
    pending = Identity.issue('admin',Store.settings,@owner,step:'verify')
    member = Identity.issue(@scope,@service,@member)
    page = request('GET','/',token:token)
    assert_equal 200, page.status
    assert_includes page.body, 'YouShallNotPass'
    %w[mark.svg icon.svg].each do |asset|
      path = "/_gate/#{asset}"
      assert_includes page.body, path
      file = request('GET',path,token:token)
      assert_equal 200, file.status
      assert_equal 'image/svg+xml',file['content-type']
      assert_equal 'no-store',file['cache-control']
      refute_match(/<script|<foreignObject|href=|onload=/i,file.body)
      refute_equal 200,request('GET',path,token:pending).status
      refute_equal 200,request('GET',path,token:member,scope:@scope).status
    end
  end

  def test_manager_can_remove_only_assigned_soft_locks
    token = Identity.issue('admin',Store.settings,@owner)
    %w[/settings /config /members/new /users /user_lists /lists /migration /streams/new].each do |path|
      assert_equal 403, request('GET',path,token:token).status, path
    end
    %w[soft hard white].product([@scope,'global','admin']).each do |type,scope|
      lock = Store.save('locks','scope'=>scope,'type'=>type,'rule'=>'192.0.2.25')
      url = "/locks/#{lock['id']}/delete"
      removable = type == 'soft' && scope == @scope
      assert_equal removable ? 303 : 403, request('POST',url,token:token).status
      assert_equal !removable, !!Store.get('locks',lock['id'])
    end
  end

  def test_grants_require_active_session_and_matching_ip
    token = Identity.issue(@scope,@service,@member)
    assert_equal 200, request('GET','/_gate/stream.js',token:token,scope:@scope).status
    pending = Identity.issue(@scope,@service,@member,step:'verify')
    refute_equal 200, request('GET','/_gate/stream.js',token:pending,scope:@scope).status
    first,second = 2.times.map { SecureRandom.hex(32) }
    post = lambda do |id, action|
      request('POST','/_gate/stream',token:token,scope:@scope,params:{'token'=>id,'action'=>action})
    end
    refute Gate.stream_allowed?(@service['id'],IP)
    assert_equal 200, post.call(first, 'start').status
    assert Gate.stream_allowed?(@service['id'],IP)
    refute Gate.stream_allowed?(@service['id'],'192.0.2.2')
    assert_equal 200, post.call(second,'start').status
    assert_equal 200, post.call(first,'stop').status
    assert Gate.stream_allowed?(@service['id'],IP)
    assert_equal 422, post.call(first,'pulse').status
    Identity.revoke(@member['id'])
    refute Gate.stream_allowed?(@service['id'],IP)
  end

  def test_stream_manual_renew_requires_live_tab_and_csrf
    row = Store.save('streams', @service.merge('connection_mode'=>'restricted','tcp'=>true,'udp'=>true))
    token = Identity.issue(@scope,row,@member)
    tab = SecureRandom.hex(32)
    post = ->(action, id = tab, csrf = true) do
      request('POST','/_gate/stream',token:token,scope:@scope,csrf:csrf,params:{'token'=>id,'action'=>action})
    end
    refute_equal 200, post.call('renew').status
    assert_equal 200, post.call('start').status
    Store.db[:leases].where(stream:row['id']).update(tcp_until:Gate.monotonic-1,udp_until:Gate.monotonic-1)
    assert_equal({'tcp'=>0,'udp'=>0}, JSON.parse(post.call('pulse').body)['windows'])
    assert_equal 403, post.call('renew',tab,false).status
    assert_equal 422, post.call('renew',SecureRandom.hex(32)).status
    response = post.call('renew')
    assert_equal 200, response.status
    assert_equal({'tcp'=>60,'udp'=>60}, JSON.parse(response.body)['windows'])
    assert_equal 200, post.call('stop').status
    assert_equal 422, post.call('renew').status
  end

  def test_otp_exempt_session_cannot_move_to_other_ip
    list = Store.save('lists', 'type'=>'ip','name'=>'Office','entries'=>[IP])
    host = Store.save('hosts', @service.except('id').merge('login'=>'gui_totp','otp_bypass_ids'=>[list['id']]))
    scope = "hosts:#{host['id']}"
    token = Identity.issue(scope,host.merge('skip_otp'=>true),@member)
    call = ->(ip, session) { portal_request('GET','/_gate/check',scope:scope,check:true,ip:ip,token:session) }
    assert_equal 401, call.call(IP, nil).status
    assert_equal 200, call.call(IP, token).status
    assert_equal 401, call.call('192.0.2.15', token).status
  end

  def test_network_exception_requires_a_live_tab_on_a_protected_stream
    list = Store.save('lists', 'type'=>'ip','name'=>'Private','entries'=>[IP, '192.0.2.2'])
    id = @service['id']
    %w[totp gui].each do |method|
      field = method == 'totp' ? 'otp_bypass_ids' : 'bypass_ids'
      stream = Store.save('streams', @service.merge('login'=>method,field=>[list['id']]))
      refute Gate.stream_allowed?(id,IP)
      page = request('GET','/_gate/stream',scope:@scope)
      assert_equal 200, page.status
      assert_includes page.body, 'sharing your public IP'
      refute_match(/Private label|192\.0\.2\.1|nginx|puma|ruby|tabler/i, page.body)
      confirm = {'action'=>'confirm'}
      assert_equal 403, request('POST','/_gate/stream',scope:@scope,params:confirm,csrf:false).status
      response = request('POST','/_gate/stream',scope:@scope,params:confirm)
      assert_equal 303, response.status
      cookie = response['set-cookie'].split(';').first.split('=').last
      refute Gate.stream_allowed?(id,IP)
      action = {'action'=>'start','token'=>SecureRandom.hex(32)}
      assert_equal 200, request('POST','/_gate/stream',scope:@scope,token:cookie,params:action).status
      assert Gate.stream_allowed?(id,IP)
      refute_equal 200, request('POST','/_gate/stream',scope:@scope,token:cookie,ip:'192.0.2.2',params:action).status
      refute Gate.stream_allowed?(id,'192.0.2.2')
      assert_equal 200, request('POST','/_gate/stream',scope:@scope,token:cookie,params:action.merge('action'=>'stop')).status
      refute Gate.stream_allowed?(id,IP)
      action['token'] = SecureRandom.hex(32)
      assert_equal 200, request('POST','/_gate/stream',scope:@scope,token:cookie,params:action).status
      Store.save('streams',stream.merge(field=>[]))
      refute Gate.stream_allowed?(id,IP)
      Gate.clear_leases(id)
    end
    Store.save('streams',@service.merge('login'=>'none'))
    assert Gate.stream_allowed?(id,IP)
  end
end
