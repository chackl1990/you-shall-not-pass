# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative 'portal_client'
require_relative 'login_form_client'

class DefensiveControlsTest < GateTest
  include PortalClient
  include LoginFormClient

  def test_a_matching_network_cannot_mask_an_error_in_the_next_otp_list
    ip = '203.0.113.44'
    host = {'login'=>'totp', 'otp_bypass_ids'=>[1, 2]}
    matching = {'name'=>'Office', 'type'=>'network', 'entries'=>['203.0.113.0/24']}
    [Sequel::DatabaseError, JSON::ParserError].each do |error|
      lookup = lambda do |kind, id|
        assert_equal 'lists', kind
        raise error if id == 2
        matching
      end
      Store.stub(:get, lookup) do
        refute Access.skip_otp?(host, ip)
        %w[hosts:1 streams:1].each do |scope|
          assert_equal :login, Access.check(host, ip, scope: scope, settings: {})
        end
      end
    end
  end

  def test_public_challenge_rejects_conflicting_tokens_and_foreign_origin
    Gate.setup
    host = Store.save('hosts', 'enabled'=>true, 'login'=>'gui')
    scope = "hosts:#{host['id']}"
    ip = '203.0.113.44'
    page = portal_request('GET', '/_gate/login', scope: scope, ip: ip, headers: {'COOKIE'=>''})
    assert_equal 200, page.status
    cookie = page['set-cookie']
    assert_match(/; path=\/; secure; httponly; samesite=strict/i, cookie)
    token = cookie[/\A__Host-csrf=([a-f0-9]{64});/, 1]
    refute_nil token
    other = token.tr('0-9a-f', '1-9a-f0')
    fields = {'operation'=>'/_gate/login', '_csrf'=>token, '_form'=>login_form_token(page)}
    headers = {'COOKIE'=>cookie.split(';').first, 'CSRF'=>token, 'ORIGIN'=>'https://portal.test'}
    submit = lambda do |params, request_headers|
      portal_request('POST', '/_gate/challenge', scope: scope, ip: ip,
                     csrf: false, params: params, headers: request_headers).status
    end
    assert_equal 403, submit.call(fields.except('_csrf'), headers.merge('CSRF'=>''))
    assert_equal 403, submit.call(fields.merge('_csrf'=>''), headers.merge('CSRF'=>''))
    assert_equal 403, submit.call(fields, headers.merge('COOKIE'=>''))
    assert_equal 403, submit.call(fields.merge('_csrf'=>other), headers)
    assert_equal 403, submit.call(fields, headers.merge('CSRF'=>other))
    assert_equal 403, submit.call(fields, headers.merge('ORIGIN'=>'https://other.example'))
    assert_equal 0, Store.db[:form_keys].count
    assert_equal 200, submit.call(fields, headers)
    assert_equal 1, Store.db[:form_keys].count
  end

  def test_upload_and_form_limits_are_independent
    host = Proxy.new_host
    host['tuning']['client_max_body_size']['value'] = '256m'
    assert_includes Proxy.proxy_settings(host, {}), 'client_max_body_size 256m;'
    assert_equal 32_768, AuthForm::LIMIT
    form = 'username=' + 'x' * (AuthForm::LIMIT - 'username='.bytesize)
    type = 'application/x-www-form-urlencoded'
    assert_equal form.bytesize - 'username='.bytesize, AuthForm.parse(form, type).fetch('username').bytesize
    assert_raises(AuthForm::Invalid) { AuthForm.parse(form + 'x', type) }
  end
end
