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

  def api(method, path, body=nil, expect: 200, ip:'192.0.2.1')
    response = @app.request(method, "https://gate.test/api/#{path}", 'HTTP_X_GATE_SCOPE'=>'admin',
      'HTTP_X_GATE_IP'=>ip, 'CONTENT_TYPE'=>'application/json', 'HTTP_AUTHORIZATION'=>"Bearer #{@token}",
      input: JSON.generate(body))
    assert_equal expect, response.status, "#{method} #{path} returned #{response.body.bytesize} bytes"
    JSON.parse(response.body)
  end

  def login
    api('POST','tokens',{'identity'=>'alice','secret'=>@password})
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
    secret = ROTP::Base32.random
    Store.save('users', @user.merge('totp_secret'=>Store.encrypt(secret)))
    first = login
    assert first['requires_2fa']
    @token = first.fetch('challenge_token')
    api('GET','reports/hosts', expect:401)
    payload = {'challenge_token'=>@token, 'code'=>ROTP::TOTP.new(secret).now}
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
      assert_equal body['locations'], host['locations']
      assert_equal 1, api('GET','reports/hosts')['proxy']
      api('GET', "nginx/dead-hosts/#{id}",expect:404)
      api('POST',"nginx/proxy-hosts/#{id}/disable")
      refute api('GET',"v1/hosts/#{id}")['enabled']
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

  def test_native_lists_and_redacted_user_directories
    @token = login.fetch('token')
    list = api('POST','v1/lists', {'name'=>'private','type'=>'ip','entries'=>['192.0.2.1']}, expect:201)
    id = list['id']
    assert_equal ['192.0.2.1'], api('GET',"v1/lists/#{id}")['entries']
    api('PUT', "v1/lists/#{id}", {'entries'=>['not-an-ip']}, expect:422)
    api('PUT', "v1/lists/#{id}", {'entries'=>['192.0.2.2']})
    api('DELETE', "v1/lists/#{id}")
    assert_empty api('GET','v1/lists')
    directory = Store.save('user_lists','name'=>'Directory','enabled'=>true,'type'=>'ldap','bind_password'=>'secret')
    assert_equal [directory.except('bind_password')], api('GET','v1/user_lists')
    assert_equal directory.except('bind_password'), api('GET',"v1/user_lists/#{directory['id']}")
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
end
