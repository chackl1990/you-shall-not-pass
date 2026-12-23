# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative 'login_form_client'
require_relative 'portal_client'
require 'rack/mock'

class TotpFormBindingTest < GateTest
  include LoginFormClient
  include PortalClient

  def setup
    super
    Gate.setup
    @app = Rack::MockRequest.new(App.new)
  end

  def console(path, session, fields = nil)
    cookie = "__Host-s_#{Identity.digest('admin')[0,12]}=#{session}; __Host-csrf=#{'b'*64}"
    env = {'HTTP_X_GATE_SCOPE'=>'admin', 'HTTP_X_GATE_IP'=>'203.0.113.76',
           'HTTP_COOKIE'=>cookie, 'HTTP_X_CSRF_TOKEN'=>'b'*64}
    @app.request(fields ? 'POST' : 'GET', "https://console.test/_gate/#{path}", env.merge(params:fields || {}))
  end

  def test_management_enrollment_and_verification_require_the_current_form_and_pending_session
    %w[enroll verify].each do |step|
      seed = ROTP::Base32.random
      user = {'admin'=>true, 'enabled'=>true, 'username'=>"user-#{step}", 'totp_required'=>true}
      user['totp_secret'] = Store.encrypt(seed) if step == 'verify'
      admin = Store.save('users', user)
      issue = -> { Identity.issue('admin', Store.settings, admin, step:step, pending:(seed if step == 'enroll')) }
      session = issue.call
      form = login_form_token(console('verify', session))
      params = {'operation'=>'/_gate/verify', '_form'=>form}
      assert_equal 403, console('challenge', session, params.except('_form')).status
      assert_equal 403, console('challenge', issue.call, params).status
      assert_equal 403, console('challenge', session, params.merge('operation'=>'/_gate/change')).status

      challenge = console('challenge', session, params)
      assert_equal 200, challenge.status
      code = ROTP::TOTP.new(seed).now
      encrypted = seal_form_fields(JSON.parse(challenge.body), code:code)
      submit = {'_sealed'=>JSON.generate(encrypted), '_form'=>form}
      assert_equal 403, console('verify', session, submit.except('_form')).status
      assert_equal 403, console('verify', session, submit.merge('_form'=>'0' * 104)).status
      assert_equal 403, console('verify', session, submit.merge('code'=>code)).status
      assert_equal 403, console('verify', issue.call, submit).status
      assert_equal 0, Identity.identities.where(uid:admin['id'], step:'active').count
      response = console('verify', session, submit)
      assert_equal(step == 'enroll' ? 200 : 303, response.status)
      assert_equal 1, Identity.identities.where(uid:admin['id'], step:'active').count
      assert_nil Identity.session('admin', Store.settings, session)
      refute Identity.accept_code(seed, code)
    end
  end

  def test_public_totp_only_and_second_factor_accept_only_bound_flat_code_submissions
    list = Store.save('user_lists', 'name'=>'Visitors', 'enabled'=>true, 'type'=>'local')
    %w[hosts streams].product(%w[totp gui_totp]).each_with_index do |(kind, mode), index|
      seed = ROTP::Base32.random
      only = mode == 'totp'
      record = {'login'=>mode, 'enabled'=>true, 'user_list_ids'=>[list['id']]}
      record['totp_keys'] = [{'secret'=>Store.encrypt(seed)}] if only
      record = Store.save(kind, record)
      scope = "#{kind}:#{record['id']}"
      session = unless only
        user = Store.save('members', 'username'=>"user-#{index}", 'list_id'=>list['id'],
                          'enabled'=>true, 'totp_secret'=>Store.encrypt(seed))
        Identity.issue(scope, record, user, step:'verify')
      end
      path = only ? '/_gate/login' : '/_gate/verify'
      request = lambda do |url, params = nil|
        portal_request(params ? 'POST' : 'GET', url, scope:scope, token:session,
                       ip:"203.0.113.#{80 + index}", params:params || {})
      end
      page = request.call(path)
      assert_includes page.body, 'id="code"'
      form = login_form_token(page)
      authorize = lambda do |value|
        request.call('/_gate/challenge', {'operation'=>path, '_form'=>value}.compact)
      end
      assert_equal 403, authorize.call(nil).status
      assert_equal 403, authorize.call('0' * 104).status
      seal = lambda do |fields|
        challenge = authorize.call(form)
        assert_equal 200, challenge.status
        {'_form'=>form, '_sealed'=>JSON.generate(seal_form_fields(JSON.parse(challenge.body), fields))}
      end
      code = ROTP::TOTP.new(seed).now
      [{code:[code]}, {code:code, extra:'ignored'}, {code:'12345'}].each do |invalid|
        assert_equal 422, request.call(path, seal.call(invalid)).status
      end
      submit = seal.call(code:code)
      assert_equal 403, request.call(path, submit.except('_form')).status
      assert_equal 403, request.call(path, submit.merge('_form'=>'f' * 104)).status
      assert_equal 403, request.call(path, submit.merge('code'=>code)).status
      assert_equal 0, Identity.identities.where(scope:scope, step:'active').count
      assert_equal(kind == 'hosts' ? 200 : 303, request.call(path, submit).status)
      assert_equal 1, Identity.identities.where(scope:scope, step:'active').count
      refute Identity.accept_code(seed, code)
    end
  end
end
