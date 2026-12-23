# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require 'rack/mock'

class AuthFormTest < GateTest
  TYPE = 'application/x-www-form-urlencoded'

  def test_flat_form_preserves_unicode_and_rejects_ambiguous_values
    fields = AuthForm.parse('username=Am%C3%A9lie+%2B+team%40example.org', "#{TYPE};charset=UTF-8")
    assert_equal 'Amélie + team@example.org', fields['username']
    ['username=a&username=b', 'username[]=a', 'username', 'username=%', 'username=%FF',
     'username=%0A', "username=\xff".b, 'x' * (AuthForm::LIMIT + 1)].each do |body|
      assert_raises(AuthForm::Invalid) { AuthForm.parse(body, TYPE) }
    end
    assert_raises(AuthForm::Invalid) { AuthForm.parse('username=a', 'text/plain') }
  end

  def test_encrypted_fields_must_be_unique_flat_strings_for_the_current_step
    ['{"code":"100000","code":"100001"}', '{"code":100000}', '{"code":["100000"]}', '[]'].each do |json|
      assert_raises(AuthForm::Invalid) { AuthForm.object(json) }
    end
    sample = {'password'=>'Pünktchen & Anton!'}
    AuthForm.validate_secrets!(:password, sample)
    assert_raises(AuthForm::Invalid) { AuthForm.validate_secrets!(:password, sample.merge('note'=>'extra')) }
    assert_raises(AuthForm::Invalid) { AuthForm.validate_secrets!(:change, sample) }
    assert_raises(AuthForm::Invalid) { AuthForm.validate_secrets!(:otp, 'code'=>'12345') }
    AuthForm.validate_secrets!(:otp, 'code'=>'012345')
    recovery = {'code'=>Array.new(4, 'a' * 8).join('-')}
    AuthForm.validate_secrets!(:verify, recovery)
    assert_raises(AuthForm::Invalid) { AuthForm.validate_secrets!(:otp, recovery) }
  end

  def test_only_the_fields_rendered_for_this_action_are_permitted
    login = {'username'=>'sample', '_sealed'=>'value', 'remember'=>'1'}
    assert AuthForm.valid?('login', login, admin: true)
    refute AuthForm.valid?('login', login, stream: true)
    refute AuthForm.valid?('login', login.merge('remember'=>'yes'))
    refute AuthForm.valid?('login', login.except('username', 'remember'), admin: true)
    assert AuthForm.valid?('setup', login.merge('timezone'=>'UTC', 'totp'=>'1'), admin: true)
    refute AuthForm.valid?('setup', login.merge('timezone'=>'UTC', 'totp'=>'2'), admin: true)
    refute AuthForm.valid?('account', {'action'=>'signout', '_sealed'=>'value'}, admin: true)
    refute AuthForm.valid?('stream', {'action'=>'pulse'}, stream: true)
    refute AuthForm.valid?('stream', {'action'=>'confirm', 'token'=>'a'*64}, stream: true)
  end

  def test_management_challenges_check_post_body_and_form_access_before_issuance
    app = Rack::MockRequest.new(App.new)
    env = {'HTTP_X_GATE_SCOPE'=>'admin', 'HTTP_X_GATE_IP'=>'192.0.2.92',
           'HTTP_COOKIE'=>"__Host-csrf=#{'a'*64}", 'HTTP_X_CSRF_TOKEN'=>'a'*64, 'CONTENT_TYPE'=>TYPE}
    post = ->(path, body) { app.post("https://console.test#{path}", env.merge(input: body)).status }
    ['operation=%2Flogin&note=a', 'operation=%2Flogin&operation=%2Flogin', 'operation=%FF',
     'operation=%2Fother', "operation=%2Flogin&_csrf=#{'b'*64}"].each do |body|
      assert_equal 403, post.call('/login/challenge', body)
    end
    assert_equal 403, post.call('/login/challenge?note=a', 'operation=%2Flogin')
    assert_equal 403, post.call('/_gate/challenge', 'operation=%2Fusers')
    assert_equal 403, post.call('/_gate/challenge', 'operation=%2F_gate%2Fverify')
    assert_equal 403, post.call('/login', 'username=sample&password=value')
    assert_equal 0, Store.db[:form_keys].count
    assert_equal 200, post.call('/_gate/challenge', 'operation=%2F_gate%2Fsetup')
    Store.save('users', 'username'=>'sample', 'enabled'=>true, 'admin'=>true)
    assert_equal 403, post.call('/_gate/challenge', 'operation=%2F_gate%2Fsetup')
    assert_equal 200, post.call('/login/challenge', 'operation=%2Flogin')
  end
end
