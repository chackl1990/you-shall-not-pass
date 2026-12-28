# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require 'rack/mock'

class ApiTest < GateTest
  class TestApp < App
    def login_delay; end
  end

  def setup
    super
    Gate.setup
    @app = Rack::MockRequest.new(TestApp.new)
    @password = 'demo-test-password'
    @user = Store.save('users', 'name'=>'Alice', 'username'=>'alice', 'enabled'=>true, 'admin'=>true,
                       'password_hash'=>Identity.password_hash(@password))
  end

  def api(method, path, body=nil, expect: 200, ip:'192.0.2.1', confirm:nil)
    response = @app.request(method, "https://gate.test/api/#{path}", 'HTTP_X_GATE_SCOPE'=>'admin',
      'HTTP_X_GATE_IP'=>ip, 'HTTP_X_CONFIRM_PASSWORD'=>confirm, 'CONTENT_TYPE'=>'application/json', 'HTTP_AUTHORIZATION'=>"Bearer #{@token}",
      input: JSON.generate(body))
    assert_equal expect, response.status, "#{method} #{path} returned #{response.body.bytesize} bytes"
    JSON.parse(response.body)
  end

  def login
    api('POST','tokens',{'identity'=>'alice','secret'=>@password})
  end

  def test_sensitive_routes_require_token_bound_confirmation_but_renaming_does_not
    @token = login.fetch('token')
    Proxy.stub(:apply,true) do
      host = api('POST','v1/hosts',{'type'=>'proxy','domains'=>['demo.test'],'scheme'=>'http',
        'port'=>80,'target'=>'old.test'},expect:201)
      path = "v1/hosts/#{host['id']}"
      ApiTokens.table.update(confirmed_until:Time.now.to_i-1)
      api('PUT',path,{'name'=>'Demo'})
      api('PUT',path,{'target'=>'new.test'},expect:403)
      api('POST',path+'/enable',{},expect:403)
      api('DELETE',path,expect:403)
      api('POST','v1/lists',{},expect:403)
      api('POST','nginx/access-lists',{},expect:403)
      api('POST','v1/streams',{},expect:403)
      assert_equal 'old.test', api('GET',path)['target']
      api('PUT',path,{'target'=>'new.test'},confirm:@password)
      assert_equal 'new.test', api('GET',path)['target']
      api('DELETE',path)
    end
  end

  def test_management_token_issuance_has_reserved_capacity
    queues = [AuthRoutes::BASIC_SLOTS, AuthRoutes::PORTAL.sign_ins]
    queues.each { |slots| slots.max.times { slots.push(true, true) } }
    assert login.fetch('token')
    assert_empty AuthRoutes::MANAGEMENT.sign_ins
  ensure
    queues.each(&:clear)
  end

  def test_token_is_separate_from_gui_and_revoked
    @token = Identity.issue('admin', Store.settings, @user)
    api('GET','users/me',expect:401)
    @token = login.fetch('token')
    assert_equal 'alice', api('GET','v1/users/me')['username']
    refute Identity.session('admin', Store.settings, @token)
    api('DELETE','tokens')
    api('GET','users/me',expect:401)
    @token = login.fetch('token')
    Identity.revoke(@user['id'])
    api('GET','users/me',expect:401)
  end

  def test_soft_lock_and_enrollment_block_api
    Store.save('users', @user.merge('totp_required'=>true))
    api('POST', 'tokens', {'identity'=>'alice','secret'=>@password}, expect:401)
    Store.save('users', @user.merge('force_change'=>true))
    api('POST', 'tokens', {'identity'=>'alice','secret'=>@password}, expect:401)
    Store.save('users', @user)
    Store.save('locks', 'scope'=>'admin', 'type'=>'soft', 'rule'=>'192.0.2.1')
    api('POST', 'tokens', {'identity'=>'alice','secret'=>@password}, expect:401)
  end

  def test_second_factor_is_single_use_and_bound_to_request_ip
    secret = Totp.random
    Store.save('users', @user.merge('totp_secret'=>Store.encrypt(secret)))
    first = login
    assert first['requires_2fa']
    @token = first.fetch('challenge_token')
    api('GET','reports/hosts', expect:401)
    payload = {'challenge_token'=>@token, 'code'=>Totp.new(secret).now}
    api('POST','tokens/2fa',payload,expect:401,ip:'192.0.2.3')
    @token = api('POST','tokens/2fa',payload).fetch('token')
    api('GET','reports/hosts')
    api('POST','tokens/2fa',payload,expect:401)
  end

  def test_compatibility_and_native_round_trip
    @token = login.fetch('token')
    Proxy.stub(:apply, true) do
      body = {'domain_names'=>['example.test'],'forward_scheme'=>'http','forward_host'=>'backend','forward_port'=>80,
              'locations'=>[{'path'=>'/foo','forward_scheme'=>'https','forward_host'=>'foo','forward_port'=>443}]}
      host = api('POST', 'nginx/proxy-hosts', body, expect:201)
      id = host.fetch('id')
      refute host.key?('upstream_http_version')
      assert_equal '1.1', api('GET',"v1/hosts/#{id}")['upstream_http_version']
      assert_equal body['locations'], host['locations']
      assert_equal 1, api('GET','reports/hosts')['proxy']
      api('GET', "nginx/dead-hosts/#{id}",expect:404)
      api('POST',"nginx/proxy-hosts/#{id}/disable")
      refute api('GET',"v1/hosts/#{id}")['enabled']
      assert_equal [false, false], api('GET',"v1/hosts/#{id}").values_at('http2','http3')
      assert_equal [true, true], api('PUT',"v1/hosts/#{id}",{'force_ssl'=>true}).values_at('http2','http3')
      api('PUT', "v1/hosts/#{id}", {'http3'=>'false'}, expect:422)
      assert_equal false, api('PUT',"v1/hosts/#{id}",{'http3'=>false})['http3']
      assert_equal false, api('GET',"v1/hosts/#{id}")['http3']
      api('PUT', "nginx/proxy-hosts/#{id}", {'access_list_id'=>123}, expect:422)
      api('PUT', "v1/hosts/#{id}", {'advanced'=>'invalid'}, expect:422)
      api('PUT', "v1/hosts/#{id}", {'enabled'=>'false'}, expect:422)
      updated = api('PUT',"nginx/proxy-hosts/#{id}",{'forward_port'=>8080})
      assert_equal 8080, updated['forward_port']
      api('DELETE', "v1/hosts/#{id}")
      assert_empty Store.all('hosts')
      stream = api('POST','v1/streams',{'name'=>'FTP','incoming_port'=>8821,'tcp'=>true,'target'=>'example.net','port'=>21},expect:201)
      refute stream['enabled']
      assert_equal 'example.net',api('GET',"nginx/streams/#{stream['id']}")['forwarding_host']
    end
  end

  def test_native_upstream_versions_are_independent_and_scoped_to_proxy_hosts
    @token = login.fetch('token')
    Proxy.stub(:apply, true) do
      attrs = {'type'=>'proxy', 'domains'=>['proxy.test'], 'target'=>'backend.test', 'port'=>443,
               'scheme'=>'https', 'http3'=>false, 'upstream_http_version'=>'3'}
      host = api('POST','v1/hosts',attrs,expect:201)
      path = "v1/hosts/#{host['id']}"
      refute host['http3']
      assert host['websockets']
      assert api('PUT',path,{'http2'=>false,'http3'=>true})['http2']
      refute api('PUT',path,{'http2'=>false})['http3']
      api('PUT',path,{'http2'=>true})
      refute api('PUT',path,{'websockets'=>false})['websockets']
      assert api('PUT',path,{'websockets'=>true})['websockets']
      assert_equal '3', api('GET',path)['upstream_http_version']
      [{'scheme'=>'http','upstream_http_version'=>'3'}, {'upstream_http_version'=>3},
       {'upstream_http_version'=>'1.0'}, {'upstream_http_version'=>'2; return 200'},
       {'upstream_http_version'=>'2','force_ssl'=>false},
       {'upstream_http_version'=>'3','locations'=>[{'path'=>'/a','port'=>80,'scheme'=>'http','target'=>'backend.test'}]}].each do |bad|
        api('PUT',path,bad,expect:422)
      end
      assert_equal '3', api('GET',path)['upstream_http_version']
      api('POST','v1/hosts',attrs.merge('type'=>'dead'),expect:422)
      api('POST','v1/streams',{'upstream_http_version'=>'2'},expect:422)
      api('PUT',"nginx/proxy-hosts/#{host['id']}",{'forward_port'=>8443})
      assert_equal '3', api('GET',path)['upstream_http_version']
      hidden = Store.save('hosts', 'name'=>'hidden', 'type'=>'proxy')
      Store.save('hosts', Store.get('hosts', host['id']).merge('manager_ids'=>[@user['id']]))
      Store.save('users', @user.merge('admin'=>false))
      @token = login.fetch('token')
      api('PUT',"v1/hosts/#{hidden['id']}",{'upstream_http_version'=>'2'},expect:404)
      updated = api('PUT',path,{'upstream_http_version'=>'2'})
      assert_equal '2', updated['upstream_http_version']
      refute updated['http3']
      changed = api('PUT',path,{'scheme'=>'http'})
      assert_equal ['1.1',true,false], changed.values_at('upstream_http_version','http2','http3')
      api('PUT',path,{'scheme'=>'https','upstream_http_version'=>'3','http3'=>true})
      plain = api('PUT',path,{'force_ssl'=>false})
      assert_equal ['1.1',false,false], plain.values_at('upstream_http_version','http2','http3')
      api('PUT',path,{'upstream_http_version'=>'3'},expect:422)
    end
  end

  def test_native_host_availability_round_trip_and_validation
    @token = login.fetch('token')
    Proxy.stub(:apply, true) do
      attrs = {'type'=>'proxy','domains'=>['availability.test'], 'target'=>'primary.test','port'=>80,
               'scheme'=>'http','maintenance_enabled'=>true,'maintenance_action'=>'html',
               'maintenance_html'=>'<h1>Maintenance</h1>','offline_action'=>'target',
               'offline_scheme'=>'https','offline_target'=>'backup.test','offline_port'=>443}
      saved = api('POST','v1/hosts',attrs,expect:201)
      path = "v1/hosts/#{saved['id']}"
      assert_equal attrs['maintenance_html'], api('GET',path)['maintenance_html']
      [{'maintenance_enabled'=>'true'}, {'offline_action'=>'unexpected'}, {'offline_target'=>'backup.test; return 200'},
       {'offline_port'=>65536}, {'offline_target'=>'primary.test','offline_port'=>80},
       {'maintenance_html'=>''}].each { |bad| api('PUT',path,bad,expect:422) }
      assert api('GET',path)['maintenance_enabled']
      reverted = api('PUT',path,{'maintenance_enabled'=>false})
      refute reverted['maintenance_enabled']
      assert_equal attrs['maintenance_html'], reverted['maintenance_html']
      npm = api('PUT',"nginx/proxy-hosts/#{saved['id']}",{'forward_port'=>81})
      refute npm.key?('maintenance_enabled')
      assert_equal 'target', api('GET',path)['offline_action']
      api('POST','v1/hosts',attrs.merge('type'=>'dead'),expect:422)
      api('POST','v1/streams',{'maintenance_enabled'=>true},expect:422)
    end
  end

  def test_native_stream_connection_mode_and_npm_compatibility
    @token = login.fetch('token')
    Proxy.stub(:apply, true) do
      attrs = {'name'=>'Stream', 'target'=>'primary.test','port'=>22,'incoming_port'=>2222,'tcp'=>true}
      created = api('POST','v1/streams',attrs,expect:201)
      path = "v1/streams/#{created['id']}"
      assert_equal 'restricted', created['connection_mode']
      assert_equal 'unrestricted', api('PUT',path,{'connection_mode'=>'unrestricted'})['connection_mode']
      api('PUT',path,{'connection_mode'=>'invalid'},expect:422)
      npm = api('PUT',"nginx/streams/#{created['id']}",{'forwarding_port'=>23})
      refute npm.key?('connection_mode')
      assert_equal 'unrestricted', api('GET',path)['connection_mode']
      api('POST','v1/hosts',{'connection_mode'=>'restricted'},expect:422)
    end
  end

  def test_native_custom_error_page_round_trip_and_validation
    @token = login.fetch('token')
    Proxy.stub(:apply, true) do
      html = " <h1>Gateway error</h1>\n"
      saved = api('POST','v1/hosts',{'type'=>'proxy','domains'=>['errors.test'], 'target'=>'primary.test',
                  'port'=>80,'scheme'=>'http','error_page_mode'=>'html','error_html'=>html},expect:201)
      path = "v1/hosts/#{saved['id']}"
      assert_equal html, api('GET',path)['error_html']
      [{'error_page_mode'=>'bad'}, {'error_html'=>''}, {'error_html'=>'x' * 262_145}].each do |bad|
        api('PUT',path,bad,expect:422)
      end
      assert_equal 'neutral', api('PUT',path,{'error_page_mode'=>'neutral'})['error_page_mode']
      npm = api('PUT',"nginx/proxy-hosts/#{saved['id']}",{'forward_port'=>81})
      refute npm.key?('error_html')
      refute npm.key?('error_page_mode')
      assert_equal html, api('GET',path)['error_html']
      api('POST','v1/streams',{'error_page_mode'=>'html','error_html'=>html},expect:422)
    end
  end

  def test_new_native_hosts_use_wildcard_unless_a_certificate_is_selected
    @token = login.fetch('token')
    exact = Certificates.issue('type'=>'self_signed','domains'=>['web.example.test'])
    wildcard = Certificates.issue('type'=>'self_signed','domains'=>['*.example.test'])
    body = {'type'=>'dead', 'domains'=>['web.example.test']}
    Proxy.stub(:apply, true) do
      [body, body.merge('certificate_id'=>nil)].each do |input|
        created = api('POST','v1/hosts',input,expect:201)
        assert_equal wildcard['id'], created['certificate_id']
        assert_nil api('PUT',"v1/hosts/#{created['id']}",{'certificate_id'=>nil})['certificate_id']
      end
      chosen = api('POST','v1/hosts',body.merge('certificate_id'=>exact['id']),expect:201)
      assert_equal exact['id'], chosen['certificate_id']
    end
  end

  def test_native_lists_and_redacted_user_directories
    @token = login.fetch('token')
    list = api('POST','v1/lists', {'name'=>'private','type'=>'ip','entries'=>['192.0.2.1']}, expect:201)
    id = list['id']
    assert_equal ['192.0.2.1'], api('GET',"v1/lists/#{id}")['entries']
    api('PUT', "v1/lists/#{id}", {'entries'=>['not-an-ip']}, expect:422)
    api('PUT', "v1/lists/#{id}", {'entries'=>['192.0.2.2']})
    api('DELETE', "v1/lists/#{id}")
    assert_empty api('GET','v1/lists')
    legacy = Store.save('user_lists','name'=>'Legacy','enabled'=>true,'type'=>'unsupported','bind_password'=>'secret')
    retired = legacy.slice('id','name').merge('type'=>'retired','enabled'=>false)
    assert_equal [retired], api('GET','v1/user_lists')
    assert_equal retired, api('GET',"v1/user_lists/#{legacy['id']}")
    api('GET','v1/groups',expect:404)
    refute_includes api('GET','users').to_s, 'password'
    assert_equal 'Deleted', api('GET','audit-log').first['action']
    assert_equal 'alice', api('GET','v1/audit').first['actor']
  end

  def test_manager_isolation_and_secret_redaction
    Store.save('users', @user.merge('admin'=>false))
    host = Store.save('hosts','type'=>'proxy','manager_ids'=>[@user['id']], 'name'=>'assigned', 'domains'=>['assigned.test'],
                      'totp_keys'=>[{'secret'=>'private'}],'advanced'=>'secret',
                      'locations'=>[{'path'=>'/', 'advanced'=>'secret'}])
    hidden = Store.save('hosts','name'=>'hidden')
    @token = login.fetch('token')
    result = api('GET','v1/hosts')
    assert_equal [host['id']], result.map { |r| r['id'] }
    refute_match(/advanced|secret|totp_keys|private/, result.to_s)
    api('GET',"v1/hosts/#{hidden['id']}",expect:404)
    api('GET','v1/users',expect:403)
    api('GET','audit-log',expect:403)
    api('GET','nginx/certificates',expect:403)
    api('GET','v1/user_lists',expect:403)
    api('GET','v1/lists',expect:403)
    api('DELETE','v1/lists/1',expect:403)
    api('PUT',"v1/hosts/#{host['id']}",{'manager_ids'=>[]},expect:403)
    api('POST','v1/hosts',{'domains'=>['evil.test']},expect:403)
    api('DELETE',"v1/hosts/#{host['id']}",expect:403)
  end

  def test_console_host_has_no_application_log_source
    @token = login.fetch('token')
    console = Store.save('hosts', 'enabled'=>true, 'type'=>'management', 'domains'=>['console.test'])
    sources = api('GET','logs/sources')
    refute_includes sources.fetch('hosts').values.flatten.map { |r| r['id'] }, console['id']
    api('GET',"logs/tail?type=host&host_type=management&host_id=#{console['id']}&channel=access",expect:404)
  end

  def test_private_status_schema_refresh_and_default_site
    %w[schema settings logs/sources nginx/access-lists nginx/certificates/dns-providers version/check].each do |path|
      api('GET',path,expect:401)
    end
    @token = login['token']
    rotated = api('GET','tokens')['token']
    api('GET','schema',expect:401)
    @token = rotated
    assert_equal 'OK', api('GET','')['status']
    assert_includes api('GET','schema')['paths'].keys,'/nginx/access-lists'
    assert api('GET','version/check').key?('current')
    assert_equal '444', api('GET','settings').first['value']
    Proxy.stub(:apply,true) do
      Management.save('settings', {'id'=>1, 'blocked_response'=>'403'}, @user)
      assert_equal '403', api('GET','settings/default-site')['value']
      assert_equal '403', api('PUT','settings/default-site',{'meta'=>{}})['value']
      assert_equal 'block', Store.settings['default_site']
      api('PUT','settings/default-site',{'value'=>'444'})
      assert_equal '444', api('GET','settings/default-site')['value']
      assert_equal '404', api('PUT','settings/default-site',{'value'=>'404'})['value']
      assert_equal '403', api('PUT','settings/default-site',{'value'=>'block'})['value']
      api('PUT','settings/default-site',{'value'=>'500'},expect:422)
      api('PUT','settings/default-site',{'value'=>'redirect','meta'=>{'advanced'=>'unsafe'}},expect:422)
    end
  end

  def test_manager_assignments_reload_implicit_proxy_roots_once_per_batch
    @token = login.fetch('token')
    user = Store.save('users', 'enabled'=>true, 'admin'=>false, 'username'=>'manager')
    path = "users/#{user['id']}/permissions"
    hosts = %w[one.test two.test].map do |domain|
      Store.save('hosts', 'type'=>'proxy', 'enabled'=>true, 'domains'=>[domain], 'target'=>'backend', 'port'=>80)
    end
    disabled = Store.save('hosts', 'type'=>'proxy', 'enabled'=>false, 'locations'=>[{'path'=>'/special'}])
    ids = hosts.map { |host| host['id'] }
    configs = []
    render = -> { configs << ids.map { |id| Proxy.locations(Store.get('hosts', id)) } }
    Proxy.stub(:apply, render) do
      api('PUT', path, {'proxy_hosts'=>'manage', 'meta'=>{'proxy_host_ids'=>ids}})
      assert_equal 1, configs.size
      hosts.each_with_index do |host, index|
        current = Store.get('hosts', host['id'])
        assert_nil LocationPolicy.resolve(current, LocationPolicy.selector(host, 0))
        assert_includes configs.first[index], "scgi_param GATE_LOCATION #{LocationPolicy.selector(current, 0)};"
      end
      api('PUT', path, {'proxy_hosts'=>'manage', 'meta'=>{'proxy_host_ids'=>ids + [disabled['id']]}})
      assert_equal 1, configs.size
      api('PUT', path, {'proxy_hosts'=>'hidden'})
      assert_equal 2, configs.size
    end
  end

  def test_user_management_permissions_and_scoped_logs
    @token = login.fetch('token')
    body = {'email'=>'member@example.org','name'=>'Member','nickname'=>'member','roles'=>[],
            'auth'=>{'type'=>'password','secret'=>'new-member-password'}}
    user = api('POST','users',body,expect:201)
    id = user['id']
    refute_includes user.to_s,'new-member-password'
    api('PUT',"users/#{id}",{'nickname'=>'edited'})
    assert_equal 'edited', api('GET',"users/#{id}")['nickname']
    host = Store.save('hosts','type'=>'proxy','domains'=>['assigned.test'])
    hidden = Store.save('hosts','type'=>'proxy','domains'=>['private.test'])
    api('PUT',"users/#{id}/permissions",{'proxy_hosts'=>'view'},expect:422)
    Proxy.stub(:apply, true) do
      api('PUT',"users/#{id}/permissions",{'proxy_hosts'=>'manage','meta'=>{'proxy_host_ids'=>[host['id']]}})
    end
    assert_equal [host['id']],api('GET',"users/#{id}?expand=permissions")['permissions']['meta']['proxy_host_ids']
    admin = @token
    @token = api('POST','tokens',{'identity'=>body['email'],'secret'=>body['auth']['secret']})['token']
    assert_equal [host['id']],api('GET','logs/sources')['hosts']['proxy'].map { |r| r['id'] }
    %w[settings schema nginx/access-lists nginx/certificates/dns-providers logs/tail?type=system].each do |path|
      api('GET',path,expect:403)
    end
    api('PUT','users/me',{'roles'=>['admin']},expect:403)
    api('POST','users',body,expect:403)
    api('DELETE',"users/#{id}",expect:403)
    api('GET',"logs/tail?type=host&host_type=proxy&host_id=#{hidden['id']}&channel=access",expect:404)
    records = [hidden,host].map { |h| {'scope'=>"hosts:#{h['id']}",'host'=>h['domains'].first,'status'=>403} }
    Logbook.stub(:recent_http,records) do
      result = api('GET',"logs/tail?type=host&host_type=proxy&host_id=#{host['id']}&channel=error")
      assert_equal 1,result['lines'].size
      refute_includes result.to_s,'private.test'
    end
    change = {'type'=>'password','secret'=>'replacement-password'}
    api('PUT','users/me/auth',change,expect:403)
    api('PUT','users/me/auth',change.merge('current'=>body['auth']['secret']))
    api('GET','users/me',expect:401)
    @token = admin
    Proxy.stub(:apply, true) { api('PUT',"users/#{id}/permissions",{'proxy_hosts'=>'hidden'}) }
    assert_empty Store.get('hosts',host['id'])['manager_ids']
    api('DELETE',"users/#{id}")
    api('GET',"users/#{id}",expect:404)
  end

  def test_two_factor_activation_backup_rotation_and_disable
    @token = login['token']
    refute api('GET','users/me/2fa')['enabled']
    secret = api('POST','users/me/2fa')['secret']
    totp = Totp.new(secret)
    api('POST','users/me/2fa/enable',{'code'=>totp.now},expect:422,ip:'192.0.2.2')
    codes = api('POST','users/me/2fa/enable',{'code'=>totp.now})['backup_codes']
    assert_equal 8,codes.size
    api('GET','users/me',expect:401)
    user = Store.get('users',@user['id'])
    @token = ApiTokens.issue(user)[:token]
    assert_equal 8, api('GET','users/me/2fa')['backup_codes_remaining']
    api('POST','users/me/2fa',expect:422)
    api('DELETE','users/me/2fa?code=000000',expect:422)
    new_codes = api('POST','users/me/2fa/backup-codes',{'code'=>totp.at(Time.now.to_i+30)})['backup_codes']
    refute_equal codes,new_codes
    refute Identity.accept_recovery(user,codes.first)
    @token = ApiTokens.issue(user)[:token]
    Store.db[:used_codes].delete
    api('DELETE','users/me/2fa',{'code'=>totp.now})
    refute Store.get('users',user['id'])['totp_secret']
    api('GET','users/me',expect:401)
  end

  def test_acl_assignment_changes_first_match_and_secret_retention
    @token = login['token']
    account = {'username'=>'service','password'=>'service-secret-password'}
    data = {'name'=>'Visitors','items'=>[account], 'satisfy_any'=>true, 'clients'=>[
      {'directive'=>'deny','address'=>'192.0.2.20'}, {'directive'=>'allow','address'=>'192.0.2.0/24'}]}
    lists = 'nginx/access-lists'
    original = api('POST',lists,data,expect:201)
    refute_includes original.to_s,'password'
    acl = original['id']
    assert_equal [original],api('GET',lists)
    host = {'domain_names'=>['private.test'],'forward_host'=>'app','forward_port'=>80,'access_list_id'=>acl}
    Proxy.stub(:apply,true) do
      saved = api('POST','nginx/proxy-hosts',host,expect:201)
      assert_equal acl,saved['access_list_id']
      path = "nginx/proxy-hosts/#{saved['id']}"
      row = Store.get('hosts',saved['id'])
      scope = "hosts:#{saved['id']}"
      assert_equal :login, Access.check(row,'192.0.2.20',scope:scope)
      assert_equal :allow, Access.check(row,'192.0.2.21',scope:scope)
      refute row['forward_auth']
      assert Identity.password_user(scope,row,'service',account['password'])
      api('DELETE',"#{lists}/#{acl}",expect:422)
      api('PUT',"#{lists}/#{acl}",{'satisfy_any'=>false,'items'=>[account.except('password')]})
      row = Store.get('hosts',saved['id'])
      assert Identity.password_user(scope,row,'service',account['password'])
      assert_equal :deny, Access.check(row,'192.0.2.20',scope:scope)
      assert_equal :login, Access.check(row,'192.0.2.21',scope:scope)
      api('PUT',path,{'access_list_id'=>0})
      assert_equal acl,api('GET',path)['access_list_id']
      api('PUT',"#{lists}/#{acl}",{'items'=>[],'clients'=>[]},expect:422)
      assert Identity.password_user(scope,row,'service',account['password'])
      assert_equal 1,api('GET',"#{lists}/#{acl}?expand=proxy_hosts")['proxy_host_count']
      api('DELETE',path)
      api('DELETE',"#{lists}/#{acl}")
      assert_empty Store.all('members')
      assert_empty Store.all('lists')
    end
  end

  def test_certificate_upload_validation_and_download
    @token = login['token']
    path = 'nginx/certificates'
    source = Certificates.issue('type'=>'self_signed','domains'=>['test.example'])
    cert,key = Certificates.paths(source['id']).map { |p| File.read(p) }
    files = {'certificate'=>cert, 'certificate_key'=>key}
    assert api('POST',"#{path}/validate",files)['certificate_key']
    api('POST',"#{path}/validate",files.merge('certificate_key'=>'invalid'),expect:422)
    assert_includes api('GET',"#{path}/dns-providers").map { |p| p['id'] },'cloudflare'
    placeholder = api('POST',path,{'provider'=>'other','nice_name'=>'Example'},expect:201)
    url = "#{path}/#{placeholder['id']}"
    Proxy.stub(:apply,true) do
      result = api('POST',"#{url}/upload",files)
      refute_includes result.to_s,'PRIVATE KEY'
      assert_equal ['test.example'],result['domain_names']
    end
    api('GET',"#{url}/download?include_private_key=true",expect:403)
    zip = @app.request('GET',"https://gate.test/api/#{url}/download",'HTTP_X_GATE_SCOPE'=>'admin',
      'HTTP_X_GATE_IP'=>'192.0.2.1','HTTP_AUTHORIZATION'=>"Bearer #{@token}")
    assert_equal 200,zip.status
    assert_equal 'application/zip', zip['content-type']
    refute_includes zip.body, 'privkey.pem'
    api('DELETE',url)
    assert_equal 'pending',api('POST',"#{path}/#{source['id']}/renew")['status']
    api('POST',path,{'provider'=>'letsencrypt','domain_names'=>['test.example']},expect:422)
    acme = api('POST',path,{'provider'=>'letsencrypt','domain_names'=>['test.example'],
      'meta'=>{'letsencrypt_agree'=>true,'letsencrypt_email'=>'test@example.org'}},expect:201)
    assert acme['meta']['staging']
    api('POST',"#{path}/#{acme['id']}/revoke",{'confirm'=>false},expect:422)
  end

  def test_location_policies_track_their_acl_without_expanding_access
    @token = login['token']
    acl = api('POST','nginx/access-lists',
      {'name'=>'Nested','clients'=>[{'directive'=>'allow','address'=>'192.0.2.0/24'}]},expect:201)
    id = acl.fetch('id')
    location = {'forward_host'=>'backend','forward_port'=>8080,'forward_scheme'=>'http',
                'path'=>'/staff/','access_list_id'=>id}
    host = {'domain_names'=>['api.test'],'forward_host'=>'backend','forward_port'=>80,'locations'=>[location]}
    Proxy.stub(:apply,true) do
      created = api('POST','nginx/proxy-hosts',host,expect:201)
      assert_equal location,created['locations'].first
      path = "nginx/proxy-hosts/#{created['id']}"
      native = "v1/hosts/#{created['id']}"
      net_id = Store.get('api_acls',id)['networks']['allow']
      api('PUT',"v1/lists/#{net_id}",{'entries'=>[]},expect:422)
      api('DELETE',"v1/lists/#{net_id}",expect:422)
      api('PUT',native,{'locations'=>[]},expect:422)
      api('PUT',path,{'locations'=>[]},expect:422)
      api('DELETE',"nginx/access-lists/#{id}",expect:422)
      updated = api('PUT',"nginx/access-lists/#{id}",
        {'items'=>[{'username'=>'test','password'=>'new-strong-pass'}]})
      assert_equal 1,updated['proxy_host_count']
      row = Store.get('hosts',created['id'])
      area = LocationPolicy.resolve(row,LocationPolicy.selector(row,1))
      assert_equal 'basic',area['login']
      assert_equal 'none',row['login']
      assert_equal :login, Access.check(area,'192.0.2.30',scope:"hosts:#{row['id']}")
      assert_equal :deny, Access.check(area,'203.0.113.1',scope:"hosts:#{row['id']}")
      api('DELETE',path)
      api('DELETE',"nginx/access-lists/#{id}")
    end
  end

  def test_local_http_validation_uses_temporary_memory
    @token = login['token']
    client = Object.new
    def client.get(path, headers)
      raise ArgumentError unless headers['Host'] == 'test.example'
      @token = path.delete_prefix(HttpChallenge::PREFIX)
      Struct.new(:code,:body).new('200', HttpChallenge.lookup(headers['Host'], @token))
    end
    def client.open_timeout=(value)
      @open = value
    end
    def client.read_timeout=(value)
      @read = value
    end
    receiver = lambda do |dest,port,proxy|
      assert_equal ['127.0.0.1',Proxy.http_port,nil],[dest,port,proxy]
      client
    end
    Net::HTTP.stub(:new,receiver) do
      route = 'nginx/certificates/test-http'
      ApiRoutes::HTTP_TEST.synchronize do
        api('POST',route,{'domains'=>['test.example']},expect:503)
      end
      assert_equal 'ok',api('POST',route,{'domains'=>['test.example']})['test.example']
      api('POST',route,{'domains'=>["invalid\nname"]},expect:422)
    end
    assert_nil HttpChallenge.lookup('test.example', client.instance_variable_get(:@token))
    refute File.exist?(File.join(Store.data, 'acme'))
  end

  def test_private_version_check_uses_only_operator_metadata
    before = ENV.to_h.slice('GATE_REVISION','GATE_LATEST_REVISION')
    ENV['GATE_REVISION'] = 'build-1'
    ENV.delete('GATE_LATEST_REVISION')
    api('GET','version/check',expect:401)
    @token = login['token']
    assert_nil api('GET','version/check')['update_available']
    ENV['GATE_LATEST_REVISION'] = 'build-2'
    assert_equal({'current'=>'build-1','latest'=>'build-2','update_available'=>true},api('GET','version/check'))
    ENV['GATE_LATEST_REVISION'] = 'build-1'
    refute api('GET','version/check')['update_available']
    Store.save('hosts','type'=>'dead','manager_ids'=>[@user['id']])
    Store.save('users', @user.merge('admin'=>false))
    @token = login['token']
    api('GET','version/check',expect:403)
  ensure
    %w[GATE_REVISION GATE_LATEST_REVISION].each { |k| ENV[k] = before[k] }
  end

  def test_preview_is_opt_in_read_only_temporary_and_bound_to_parent_token_and_ip
    prior = ENV.delete('GATE_MANAGER_PREVIEW')
    admin = @token = login.fetch('token')
    target = Store.save('users','enabled'=>true,'admin'=>false,'username'=>'manager')
    path = "users/#{target['id']}/login"
    api('POST',path,expect:403,confirm:@password)
    ENV['GATE_MANAGER_PREVIEW'] = '1'
    api('POST','users/me/login',expect:403,confirm:@password)
    api('POST',path,expect:403,confirm:@password)
    assigned = Store.save('hosts','type'=>'proxy','manager_ids'=>[target['id']])
    hidden = Store.save('hosts','type'=>'proxy')
    api('POST',path,expect:403)
    result = api('POST',path,confirm:@password)
    assert result['read_only']
    assert_operator Time.iso8601(result['expires']).to_i, :<=, Time.now.to_i+300
    @token = result['token']
    assert_includes Store.recent('audit',1).first['action'], 'preview'
    refute Identity.session('admin',Store.settings,@token)
    assert_equal [assigned['id']],api('GET','v1/hosts').map { |r| r['id'] }
    api('GET',"v1/hosts/#{hidden['id']}",expect:404)
    api('GET','v1/hosts',ip:'192.0.2.2',expect:401)
    api('POST',"nginx/proxy-hosts/#{assigned['id']}/disable",expect:403)
    api('DELETE',"v1/hosts/#{assigned['id']}",expect:403)
    api('PUT','users/me/auth',expect:403)
    api('POST','tokens',{'identity'=>'alice','secret'=>@password},expect:403)
    api('GET','tokens',expect:403)
    api('GET','v1/tokens',expect:403)
    api('GET','version/check',expect:403)
    api('POST',path,expect:403,confirm:@password)
    preview = @token
    @token = admin
    api('GET','tokens')
    @token = preview
    api('GET','v1/hosts',expect:401)
    @token = login['token']
    @token = api('POST',path,confirm:@password)['token']
    ApiTokens.table.where(verifier:Identity.digest(@token)).update(expires:Time.now.to_i-1)
    api('GET','v1/hosts',expect:401)
    @token = login['token']
    @token = api('POST',path,confirm:@password)['token']
    Store.save('users',target.merge('admin'=>true))
    api('GET','v1/hosts',expect:401)
  ensure
    ENV['GATE_MANAGER_PREVIEW'] = prior
  end
end
