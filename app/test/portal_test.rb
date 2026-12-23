# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative 'portal_client'
require 'rack/mock'

class PortalTest < GateTest
  include PortalClient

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
      assert_equal 403, portal_request('POST','/_gate/login',scope:@scope,params:{'_sealed'=>"\0"*8000}).status
      assert_equal 403, portal_request('POST','/_gate/challenge',scope:@scope,params:{'operation'=>'/users'}).status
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
      assert_equal 403, PortalPolicy.new.call(base.merge(override)).first
    end
    assert_equal 401, PortalPolicy.new.call(base).first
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

  def test_private_channel_rejects_truncated_or_oversize_responses
    [[0].pack('N'), [PortalProtocol::RESPONSE_LIMIT + 1].pack('N'), [6].pack('N') + '{}'].each do |data|
      assert_raises(IOError) { PortalProtocol.read(StringIO.new(data), PortalProtocol::RESPONSE_LIMIT) }
    end
  end
end
