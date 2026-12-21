# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/auth_routes'

class IdentityTest < GateTest
  PASSWORD = 'correct-horse-123!'
  HASH = Identity.password_hash(PASSWORD)

  def setup
    super
    @user = Store.save('users', 'username'=>'operator', 'enabled'=>true, 'password_hash'=>HASH)
    @owner = Store.save('users', 'username'=>'owner', 'enabled'=>true, 'admin'=>true, 'password_hash'=>HASH)
    @host = Store.save('hosts', 'enabled'=>true, 'user_ids'=>[@user['id']], 'login'=>'gui')
    @scope = "hosts:#{@host['id']}"
  end

  def test_management_privileges_are_not_access_privileges
    assert Identity.manager?(@owner)
    refute Identity.permitted?(@scope, @host, @owner)
    refute Identity.manager?(@user)
    assert Identity.permitted?(@scope, @host, @user)
    Store.save('hosts', @host.merge('manager_ids'=>[@user['id']]))
    assert Identity.manager?(@user)
    refute Identity.manager?(@user.merge('enabled'=>false))
  end

  def test_basic_import_override_remains_local
    host = @host.merge('login'=>'basic', 'basic_credentials'=>[
      {'username'=>'operator', 'password_hash'=>Identity.password_hash('migrated secret A')}
    ])
    assert_equal @user, Identity.password_user(@scope, host, 'operator', 'migrated secret A')
    refute Identity.password_user(@scope, host, 'operator', PASSWORD)
    refute Identity.password_user(@scope, @host, 'operator', 'migrated secret A')
    assert_equal @user, Identity.password_user(@scope, @host, 'operator', PASSWORD)
  end

  def test_totp_required_when_configured
    refute Identity.totp_required?('admin', {}, @owner)
    assert Identity.totp_required?('admin', {}, @owner.merge('totp_required'=>true))
    assert Identity.totp_required?('admin', {}, @owner.merge('totp_secret'=>'set'))
    assert Identity.totp_required?(@scope, @host.merge('login'=>'gui_totp'), @user)
    assert Identity.totp_required?(@scope, @host.merge('totp_user_ids'=>[@user['id']]), @user)
  end

  def test_recovery_requires_enrollment_and_codes_are_single_use
    assert_raises(ArgumentError) { Identity.generate_recovery(@user) }
    user = @user.merge('totp_secret'=>Store.encrypt(ROTP::Base32.random))
    codes = Identity.generate_recovery(user)
    assert_equal 8, codes.uniq.length
    refute Identity.accept_recovery(@owner, codes.first)
    refute Identity.accept_recovery(user.merge('id'=>@owner['id']), codes.first)
    refute Identity.accept_recovery(user.merge('totp_secret'=>'changed'), codes.first)
    assert Identity.accept_recovery(user, codes.first)
    refute Identity.accept_recovery(user, codes.first)
    Identity.generate_recovery(user)
    refute Identity.accept_recovery(user, codes.last)
  end

  def test_totp_step_is_single_use
    seed = ROTP::Base32.random
    code = ROTP::TOTP.new(seed).now
    assert Identity.accept_code(seed, code)
    refute Identity.accept_code(seed, code)
    refute Identity.accept_code(seed, '12345')
  end

  def test_membership_revocation_ends_remembered_session
    group = Store.save('groups', 'user_ids'=>[@user['id']])
    @host.merge!('group_ids'=>[group['id']], 'user_ids'=>[])
    token = Identity.issue(@scope, @host, @user, remember: true)
    assert_equal @user, Identity.session(@scope, @host, token)[:user]
    refute Identity.session('admin', Store.settings, token)
    Store.delete('groups', group['id'])
    refute Identity.session(@scope, @host, token)
  end

  def test_session_hash_and_revocation
    token = Identity.issue(@scope, @host, @user)
    assert Identity.session(@scope, @host, token)
    refute_equal token, Identity.identities.first[:verifier]
    refute Identity.session(@scope, @host.merge('login'=>'gui_totp'), token)
    Identity.revoke(@user['id'])
    refute Identity.session(@scope, @host, token)
  end

  def test_pending_ticket_is_not_an_active_session
    token = Identity.issue(@scope, @host, @user, step: 'verify')
    assert_equal 'verify', Identity.session(@scope, @host, token)[:step]
    Identity.identities.update(expires: Time.now.to_i - 1)
    refute Identity.session(@scope, @host, token)
  end

  def test_named_key_revocation_ends_code_only_session
    host = @host.merge('login'=>'totp', 'totp_keys'=>[{'name'=>'device', 'secret'=>'x'}])
    token = Identity.issue(@scope, host, nil)
    assert Identity.session(@scope, host, token)
    refute Identity.session(@scope, host.merge('totp_keys'=>[]), token)
  end

  def test_challenge_is_bound_expiring_and_single_use
    binding = 'peer|csrf|operation|session'
    body = sealed(binding)
    assert_raises(ArgumentError) { Identity.unseal('wrong', body) }
    assert_equal({'password'=>PASSWORD}, Identity.unseal(binding, body))
    assert_raises(ArgumentError) { Identity.unseal(binding, body) }
    old = sealed(binding)
    Store.db[:form_keys].update(expires: Time.now.to_i - 1)
    assert_raises(ArgumentError) { Identity.unseal(binding, old) }
  end

  def test_native_basic_auth_and_forced_change
    app = Class.new do
      include AuthRoutes
      attr_reader :force_change
      def initialize(env, host, scope)
        @resource, @scope, @ip = host, scope, '192.0.2.1'
        @req = Rack::Request.new(env)
      end
      def login_delay = nil
    end
    env = Rack::MockRequest.env_for("https://example.test/")
    host = @host.merge('login'=>'basic')
    refute app.new(env, host, @scope).authorized?
    env['HTTP_AUTHORIZATION'] = "Basic #{Base64.strict_encode64("operator:#{PASSWORD}")}"
    assert app.new(env, host, @scope).authorized?
    Store.save('users', @user.merge('force_change'=>true))
    login = app.new(env, host, @scope)
    refute login.authorized?
    assert login.force_change
    Store.save('locks', 'type'=>'soft', 'scope'=>@scope, 'rule'=>'192.0.2.1')
    locked = app.new(env, host, @scope)
    refute locked.authorized?
    refute locked.force_change
  end

  private

  def sealed(binding)
    info = Identity.challenge(binding)
    pair = OpenSSL::PKey.generate_key('X25519')
    server = OpenSSL::PKey.read(Base64.strict_decode64(info[:public_key]))
    cipher = OpenSSL::Cipher.new('aes-256-gcm').encrypt
    cipher.key = OpenSSL::KDF.hkdf(pair.derive(server), salt: info[:id], info: 'nrg/form/v1', length: 32, hash: 'SHA256')
    iv = cipher.random_iv
    cipher.auth_data = info[:id]
    bytes = cipher.update(JSON.generate(password: PASSWORD)) + cipher.final + cipher.auth_tag
    { 'id'=>info[:id], 'key'=>Base64.strict_encode64(pair.public_to_der),
      'iv'=>Base64.strict_encode64(iv), 'data'=>Base64.strict_encode64(bytes) }
  end
end
