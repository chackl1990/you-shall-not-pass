# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative 'login_form_client'
require_relative 'portal_client'
require 'rack/mock'
require 'stringio'

class LoginFormBindingTest < GateTest
  include LoginFormClient
  include PortalClient

  IP = '203.0.113.72'
  CSRF = 'c' * 64
  LOGIN = 'https://console.test/login'

  def setup
    super
    Gate.setup
    @app = Rack::MockRequest.new(App.new)
    @env = {'HTTP_X_GATE_SCOPE'=>'admin', 'HTTP_X_GATE_IP'=>IP,
            'HTTP_COOKIE'=>"__Host-csrf=#{CSRF}", 'HTTP_X_CSRF_TOKEN'=>CSRF}
    @admin = Store.save('users', 'username'=>'manager', 'admin'=>true, 'enabled'=>true)
  end

  def login_form
    page = @app.get(LOGIN, @env)
    assert_equal 200, page.status
    assert_equal 'no-store', page['cache-control']
    login_form_token(page)
  end

  def challenge(token, env = @env)
    fields = {'operation'=>'/login', '_form'=>token}.compact
    @app.post("#{LOGIN}/challenge", env.merge(params: fields))
  end

  def submit(fields)
    @app.post(LOGIN, @env.merge(params: fields))
  end

  def test_management_requires_the_rendered_form_before_issuing_a_challenge
    key = login_form
    assert_equal 403, challenge(nil).status
    assert_equal 403, challenge(key[0...-1] + (key.end_with?('0') ? '1' : '0')).status
    assert_equal 403, challenge(key, @env.merge('HTTP_X_GATE_IP'=>'203.0.113.73')).status
    changed = 'd' * 64
    assert_equal 403, challenge(key, @env.merge('HTTP_COOKIE'=>"__Host-csrf=#{changed}",
                                               'HTTP_X_CSRF_TOKEN'=>changed)).status
    session = Identity.issue('admin', Store.settings, @admin)
    cookie = "#{@env['HTTP_COOKIE']}; __Host-s_#{Identity.digest('admin')[0,12]}=#{session}"
    assert_equal 403, challenge(key, @env.merge('HTTP_COOKIE'=>cookie)).status
    assert_equal 0, Store.db[:form_keys].count
    assert_equal 200, challenge(key).status
  end

  def test_form_expiry_and_action_are_checked_on_both_requests
    now = Time.now
    key = Time.stub(:now, now) { login_form }
    refute Identity.valid_form?('different operation', key)
    issued = Time.stub(:now, now + Identity::FORM_LIFETIME - 1) { challenge(key) }
    assert_equal 200, issued.status
    envelope = seal_form_fields(JSON.parse(issued.body), password:'valid password')
    Time.stub(:now, now + Identity::FORM_LIFETIME) do
      assert_equal 403, challenge(key).status
      assert_equal 403, submit('username'=>'manager', '_form'=>key, '_sealed'=>JSON.generate(envelope)).status
    end
    # The 90-second challenge itself has not expired or been consumed.
    assert_equal 1, Store.db[:form_keys].count
  end

  def test_two_tabs_keep_independent_challenges_and_submissions_are_one_use
    password = 'valid password'
    Store.save('users', @admin.merge('password_hash'=>Identity.password_hash(password)))
    first, second = login_form, login_form
    refute_equal first, second
    issued = challenge(first)
    assert_equal 200, issued.status
    assert_equal 200, challenge(second).status
    fields = {'username'=>'manager', '_form'=>first,
              '_sealed'=>JSON.generate(seal_form_fields(JSON.parse(issued.body), password:password))}
    assert_equal 403, submit(fields.except('_form')).status
    assert_equal 403, submit(fields.merge('_form'=>'0' * 104)).status
    assert_equal 403, submit(fields.merge('_sealed'=>'{"key":{"extra":"field"}}')).status
    assert_equal 422, submit(fields.merge('_form'=>second)).status
    assert_empty Store.db[:identities].all
    assert_equal 303, submit(fields).status
    assert_equal 422, submit(fields).status
    assert_equal 1, Store.db[:identities].count
  end

  def test_public_login_key_is_scoped_and_required_on_the_final_post
    host = Store.save('hosts', 'enabled'=>true, 'login'=>'gui')
    stream = Store.save('streams', 'enabled'=>true, 'login'=>'gui')
    scope = "hosts:#{host['id']}"
    page = portal_request('GET', '/_gate/login', scope:scope, ip:IP)
    form = {'_form'=>login_form_token(page), 'operation'=>'/_gate/login'}
    request = lambda do |params, target|
      portal_request('POST', '/_gate/challenge', scope:target, ip:IP, params:params)
    end
    assert_equal 403, request.call(form.except('_form'), scope).status
    assert_equal 403, request.call(form, "streams:#{stream['id']}").status
    assert_equal 403, request.call(form.merge('_form'=>login_form), scope).status
    assert_equal 0, Store.db[:form_keys].count
    issued = request.call(form, scope)
    assert_equal 200, issued.status
    sealed = JSON.generate(seal_form_fields(JSON.parse(issued.body), password:'sample password'))
    fields = {'username'=>'user', '_sealed'=>sealed}
    [fields, fields.merge('_form'=>'a' * 104)].each do |body|
      assert_equal 403, portal_request('POST', '/_gate/login', scope:scope, ip:IP, params:body).status
    end
    assert_equal 1, Store.db[:form_keys].count
    assert_empty Store.db[:identities].all
  end

  def test_portal_requests_are_flat_and_unique_but_rendering_responses_can_be_nested
    read = lambda do |raw, limit|
      PortalProtocol.read(StringIO.new([raw.bytesize].pack('N') + raw), limit)
    end
    ['{"op":"login","op":"verify"}', '{"op":{"login":"value"}}', '{"op":[]}', '{"op":{}}',
     '{"op":null}', '{"op":1}', '[]'].each do |raw|
      assert_raises(JSON::ParserError, IOError) { read.call(raw, PortalProtocol::REQUEST_LIMIT) }
    end
    assert_equal({'data'=>{'key'=>'value'}}, read.call('{"data":{"key":"value"}}', PortalProtocol::RESPONSE_LIMIT))
  end
end
