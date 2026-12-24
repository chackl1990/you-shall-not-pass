# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative 'portal_client'
require_relative 'login_form_client'
require 'rack/mock'

class PortalTest < GateTest
  include PortalClient
  include LoginFormClient

  def setup
    super
    Gate.setup
    host = Store.save('hosts','enabled'=>true,'login'=>'gui','name'=>'Private internal name')
    @scope = "hosts:#{host['id']}"
  end

  def login(scope = @scope, headers = {})
    portal_request('GET','/_gate/login',scope:scope,headers:headers)
  end

  def test_fresh_process_and_private_channels
    worker = start_public
    refute_equal Process.pid, worker.pid
    assert worker.alive?
    assert_match(/^Seccomp:\s+2$/, File.read("/proc/#{worker.pid}/status"))
    Dir["/proc/#{worker.pid}/task/*/status"].each do |file|
      assert_match(/^Seccomp:\s+2$/, File.read(file))
    end
    descriptors = Dir["/proc/#{worker.pid}/fd/*"].filter_map { |fd| File.readlink(fd) rescue nil }
    refute descriptors.any? { |name| name.include?('gate.sqlite') || name.include?('master.key') }
    assert_equal 0o600, File.stat(@public_path).mode & 0o777 if ENV['YSNP_CONTAINER']
    otp = Store.save('hosts', 'enabled'=>true, 'login'=>'totp')
    pages = 16.times.map { |i| Thread.new { login(i.even? ? "hosts:#{otp['id']}" : @scope) } }
    pages.each_with_index do |task, i|
      assert_equal 200, task.value.status
      assert_includes task.value.body, i.even? ? 'id="code"' : 'id="password"'
      refute_includes task.value.body, '@@'
    end
    assert worker.healthy?
  end

  def test_supervisor_replaces_lost_public_process_and_throttles_repeated_failures
    worker = start_public
    initial = worker.pid
    assert_nil worker.recover(now: 0)
    worker.stop
    refute worker.healthy?
    first = worker.recover(now: 1)
    assert first
    refute_equal initial, first
    assert worker.healthy?
    worker.stop
    assert_nil worker.recover(now: 2)
    assert_nil worker.stub(:launch, -> { raise IOError }) { worker.recover(now: 6) }
    refute worker.alive?
    assert_nil worker.recover(now: 15)
    assert worker.recover(now: 16)
    assert_includes login.body, 'id="password"'
  end

  def test_one_failed_render_preserves_the_next_exchange
    hook = File.join(@tmp, 'broken_page.rb')
    File.write(hook, <<~RUBY)
      module FailedPage
        def html
          raise 'private error text' if @auth_error || @resource['login'] == 'totp'
          super
        end
      end
      class Portal
        prepend FailedPage
      end
    RUBY
    spawn = Process.method(:spawn)
    inject = ->(env, ruby, *args) { spawn.call(env, ruby, "-r#{hook}", *args) }
    worker = Process.stub(:spawn, inject) { start_public }
    otp = Store.save('hosts', 'enabled'=>true, 'login'=>'totp')
    error = login("hosts:#{otp['id']}")
    assert_equal 503, error.status
    refute_includes error.body, 'private error text'
    assert worker.alive?
    assert_includes login.body, 'id="password"'
  end

  def test_health_requires_real_render_and_private_scope
    app = Rack::MockRequest.new(App.new(portal: start_public))
    url = 'http://localhost/health'
    assert_equal 403, app.get(url).status
    env = {'HTTP_X_GATE_SCOPE'=>'health'}
    assert_equal 403, app.post(url, env).status
    assert_equal 403, app.get('http://localhost/_gate/login', env).status
    assert_equal 204, app.get(url, env).status
    @public.stop
    assert_equal 503, app.get(url, env).status
  end

  def test_public_filters_clients_before_any_policy_exchange
    start_public
    fields = {'_form'=>login_form_token(login)}
    calls = []
    original = PortalPolicy.method(:new)
    capture = lambda do
      policy = original.call
      callback = policy.method(:call)
      policy.define_singleton_method(:call) { |request| calls << request; callback.call(request) }
      policy
    end
    PortalPolicy.stub(:new, capture) do
      %w[admin metrics health global].each { |scope| assert_equal 403, login(scope).status }
      %w[/login /_gate/setup /_gate/check /_gate/stream /api/tokens /metrics /hosts /_gate/gate.js].each do |path|
        assert_equal 403, portal_request('GET',path,scope:@scope).status
      end
      assert_equal 403, portal_request('POST','/_gate/login',scope:@scope,csrf:false).status
      assert_equal 403, portal_request('POST','/_gate/login',scope:@scope,params:fields.merge('_sealed'=>"\0"*8000)).status
      assert_equal 403, portal_request('POST','/_gate/challenge',scope:@scope,params:fields.merge('operation'=>'/users')).status
      form = fields.merge('operation'=>'/_gate/login')
      [form.merge('note'=>'extra'), fields.merge('operation'=>['/_gate/login'] * 2), fields, {}].each do |params|
        assert_equal 403, portal_request('POST','/_gate/challenge',scope:@scope,params:params).status
      end
      [{'HAS_QUERY'=>'?'}, {'CSRF'=>'b'*64}, {'CONTENT_TYPE'=>'text/plain'}].each do |headers|
        assert_equal 403, portal_request('POST','/_gate/challenge',scope:@scope,params:form,headers:headers).status
      end
      assert_equal 403, portal_request('POST','/_gate/login',scope:@scope,params:fields.merge('username'=>'sample')).status
      assert_equal 403, portal_request('POST','/_gate/login',scope:@scope,params:fields.merge('_sealed'=>'{"note":"extra"}')).status
      assert_equal 403, portal_request('POST','/_gate/logout',scope:@scope,params:{'note'=>'extra'}).status
      assert_empty calls
      page = login(@scope, 'AUTHORIZATION'=>'Bearer private', 'COOKIE'=>"__Host-csrf=#{'a'*64}; other=private")
      assert_equal 200, page.status
      refute_includes page.body, 'Private internal name'
      assert_equal [{'peer'=>'192.0.2.1','op'=>'login','scope'=>@scope,'submit'=>'0','csrf'=>'a'*64}], calls
    end
  end

  def test_policy_rejects_non_portal_commands_even_on_private_channel
    base = {'op'=>'check', 'tls'=>'1', 'scope'=>@scope, 'peer'=>'192.0.2.1'}
    [{'scope'=>'admin'}, {'scope'=>'metrics'}, {'op'=>'setup'}, {'op'=>'global'},
     {'path'=>'/users'}, {'uid'=>'1'}, {'session'=>{}}, {'selector'=>'1'}].each do |override|
      assert_equal 403, PortalPolicy.new.call(base.merge(override), access: true).first
    end
    assert_equal 403, PortalPolicy.new.call(base).first
    assert_equal 401, PortalPolicy.new.call(base, access: true).first
    form = {'op'=>'login','scope'=>@scope,'peer'=>'192.0.2.1','csrf'=>'a'*64,'submit'=>'0'}
    assert_equal 403, PortalPolicy.new.call(form, access: true).first
    user = Store.save('users', 'admin'=>true, 'username'=>'manager', 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, user)
    assert_equal 303, portal_request('POST','/_gate/logout',scope:@scope,token:token).status
    assert Identity.session('admin',Store.settings,token)
  end

  def test_malformed_frames_cannot_kill_or_desynchronize_public
    start_public
    ["999999:", "4:abc\0,", "8:broken!\0,"].each do |bytes|
      portal_connect do |socket|
        socket.write(bytes)
        socket.close_write
        assert_match(/\AStatus: 403/,socket.read)
      end
    end
    assert_equal 200, login.status
  end

  def test_console_requires_a_current_access_decision_with_the_effective_client_ip
    start_public
    console = Store.save('hosts', {'enabled'=>true, 'type'=>'management', 'domains'=>['console.test'],
                                    'cloudflare_only'=>true, 'login'=>'none'})
    scope = "hosts:#{console['id']}"
    Feeds.update('cloudflare', ['192.0.2.0/24'], 3600)
    fields = {'GATE_LOCATION'=>LocationPolicy.selector(console, 0), 'CF_IP'=>'203.0.113.1'}
    check = lambda do |peer|
      portal_request('GET','/_gate/check',scope:scope,ip:peer,check:true,headers:fields)
    end
    assert_equal 403, check.call('198.51.100.1').status
    approved = check.call('192.0.2.1')
    assert_equal 200, approved.status
    assert_equal '203.0.113.1', approved['x-gate-client']
    Store.save('hosts', console.merge('enabled'=>false))
    assert_equal 403, check.call('192.0.2.1').status
  end

  def test_listener_separation_and_locks_with_public_stopped
    start_public
    assert @checks.alive?
    assert_equal 0o600, File.stat(File.join(Store.data, 'run', 'checks.sock')).mode & 0o777 if ENV['YSNP_CONTAINER']
    assert_equal 403, login(@scope, 'GATE_CHECK'=>'1', 'CONTENT_LENGTH'=>'1000').status
    @public.stop
    host = Store.save('hosts', 'enabled'=>true, 'login'=>'none')
    scope = "hosts:#{host['id']}"
    probe = ->(fields = {}) { portal_request('GET','',scope:scope,check:true,headers:fields).status }
    assert_equal 403, probe.call('GATE_CHECK'=>'0')
    assert_equal 403, probe.call('PATH_INFO'=>'/login')
    assert_equal 403, probe.call('METHOD'=>'POST')
    assert_equal 200, probe.call
    Store.save('locks', 'type'=>'hard', 'scope'=>scope, 'rule'=>'192.0.2.1')
    assert_equal 403, probe.call
    assert @checks.alive?
  end

  def test_nginx_default_http_host_does_not_choose_policy_or_deny_every_request
    host = Store.save('hosts', 'enabled'=>true, 'type'=>'proxy', 'login'=>'none')
    scope = "hosts:#{host['id']}"
    fields = {'HTTP_HOST'=>'unrelated.example.test:8443'}
    check = ->(target, headers) { portal_request('GET','',scope:target,check:true,headers:headers).status }
    assert_equal 204, check.call('global', fields)
    route = fields.merge('GATE_LOCATION'=>LocationPolicy.selector(host, 0))
    assert_equal 200, check.call(scope, route)
    assert_equal 401, check.call(@scope, fields)
    assert_equal 403, check.call(scope, route.merge('HTTP_OTHER'=>'unknown'))
    assert_equal 403, check.call(scope, route.merge('PATH_INFO'=>'/login'))
    Store.save('locks', 'type'=>'hard', 'scope'=>scope, 'rule'=>'192.0.2.1')
    assert_equal 403, check.call(scope, route)
    assert_equal 204, check.call('global', fields)
  end

  def test_denial_diagnostics_are_rate_limited_private_and_do_not_cache_policy
    start_public
    host = Store.save('hosts', 'enabled'=>true, 'type'=>'proxy', 'login'=>'none', 'default_rule'=>'deny')
    scope = "hosts:#{host['id']}"
    probe = ->(headers = {}) do
      portal_request('GET','',scope:scope,check:true,headers:headers)
    end
    selector = LocationPolicy.selector(host, 0)
    3.times do
      response = probe.call('GATE_LOCATION'=>selector, 'COOKIE'=>'example=private-value')
      assert_equal 403, response.status
      assert_empty response.body
      refute_includes response.headers.to_s, 'allow rule'
    end
    host = Store.save('hosts', host.merge('default_rule'=>'allow'))
    assert_equal 403, probe.call('GATE_LOCATION'=>selector).status
    current = {'GATE_LOCATION'=>LocationPolicy.selector(host, 0)}
    assert_equal 200, probe.call(current).status
    assert_equal 403, probe.call(current.merge('XFF'=>'invalid-secret')).status
    assert_equal 403, probe.call(current.merge('PATH_INFO'=>'/sensitive')).status
    Store.save('locks', 'type'=>'hard', 'scope'=>scope, 'rule'=>'192.0.2.1')
    assert_equal 403, probe.call(current).status
    path = LogFiles.active('ruby_management')
    messages = File.read(path)
    assert_equal 1, messages.lines.count { |line| line.include?("Access check 403 · #{scope} · No matching allow rule") }
    assert_includes messages, 'Angie host revision differs'
    assert_includes messages, 'Invalid check metadata'
    assert_includes messages, 'Unexpected Angie check fields'
    assert_includes messages, 'Hard lock matched'
    refute_match(/private-value|invalid-secret|sensitive|192\.0\.2|[0-9a-f]{64}/, messages)
    Store.save('settings',Store.settings.merge('monitoring_enabled'=>false))
    assert_equal 403, probe.call('SCHEME'=>'invalid').status
    assert_equal messages, File.read(path)
  end

  def test_bodyless_access_check_with_original_post_length
    # NGINX 1.30 copies the main Content-Length even with scgi_pass_request_body off.
    # Keep the sending socket open like NGINX. There are no body bytes to read.
    host = Store.save('hosts', 'enabled'=>true, 'login'=>'none')
    start_public
    check = ->(scope, size) do
      portal_request('GET','/_gate/check',scope:scope,check:true,headers:{'CONTENT_LENGTH'=>size}).status
    end
    assert_equal 200, check.call("hosts:#{host['id']}", '46')
    assert_equal 200, check.call("hosts:#{host['id']}", '10737418240')
    assert_equal 401, check.call(@scope, '46')
    assert_equal 204, check.call('global', '46')
    assert_equal 403, check.call(@scope, '-1')
    assert_equal 403, login(@scope, 'CONTENT_LENGTH'=>'32769').status
  end

  def test_private_channel_rejects_truncated_or_oversize_responses
    [[0].pack('N'), [PortalProtocol::RESPONSE_LIMIT + 1].pack('N'), [6].pack('N') + '{}'].each do |data|
      assert_raises(IOError) { PortalProtocol.read(StringIO.new(data), PortalProtocol::RESPONSE_LIMIT) }
    end
  end
end
