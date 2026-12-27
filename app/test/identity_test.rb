# frozen_string_literal: true

require_relative 'helper'
require_relative 'login_form_client'
require_relative '../lib/portal_policy'

class IdentityTest < GateTest
  include LoginFormClient

  PASSWORD = 'correct-horse-123!'
  HASH = Identity.password_hash(PASSWORD)

  def test_minimum_password_length
    assert_raises(ArgumentError) { Identity.password_hash('123456789') }
    assert Identity.matches?(Identity.password_hash('1234567890'), '1234567890')
  end

  def setup
    super
    @list = Store.save('user_lists', 'name'=>'Operators', 'type'=>'local', 'enabled'=>true)
    @user = Store.save('members', 'username'=>'operator', 'enabled'=>true, 'password_hash'=>HASH, 'list_id'=>@list['id'])
    @owner = Store.save('users', 'username'=>'owner', 'enabled'=>true, 'admin'=>true, 'password_hash'=>HASH)
    @host = Store.save('hosts', 'enabled'=>true, 'user_list_ids'=>[@list['id']], 'login'=>'gui')
    @scope = "hosts:#{@host['id']}"
  end

  def test_management_privileges_are_not_access_privileges
    assert Identity.manager?(@owner)
    refute Identity.permitted?(@scope, @host, @owner)
    refute Identity.manager?(@user)
    assert Identity.permitted?(@scope, @host, @user)
    manager = Store.save('users', 'username'=>'operator', 'enabled'=>true, 'password_hash'=>HASH)
    Store.save('hosts', @host.merge('manager_ids'=>[manager['id']]))
    assert Identity.manager?(manager)
    refute Identity.manager?(manager.merge('enabled'=>false))
    refute Identity.manager?(@user.merge('admin'=>true))
    assert_equal manager, Identity.password_user('admin', {}, 'operator', PASSWORD)
    assert_equal @user, Identity.password_user(@scope, @host, 'operator', PASSWORD)
    refute Identity.password_user(@scope, @host, 'owner', PASSWORD)
  end

  def test_assignment_query_preserves_numeric_ids_and_immediate_revocation
    manager = Store.save('users', 'username'=>'manager', 'enabled'=>true)
    id = manager['id']
    [[id.to_s], [true], {'other'=>id}, nil].each do |invalid|
      Store.save('hosts', @host.merge('manager_ids'=>invalid))
      refute Identity.manager?(manager)
    end
    Store.db.transaction(rollback: :always) do
      Store.save('hosts', @host.merge('manager_ids'=>[id]))
      assert Identity.manager?(manager)
    end
    refute Identity.manager?(manager)
    stream = Store.save('streams', 'manager_ids'=>[id])
    assert Identity.manager?(manager)
    refute Identity.manager?(manager.merge('list_id'=>1))
    Thread.new { Store.delete('streams', stream['id']) }.value
    refute Identity.manager?(manager)
  end

  def test_service_policy_uses_current_service_and_settings
    id = @host['id']
    assert_equal [@host, Store.settings], Store.service_policy('hosts'.b, id.to_s)
    Store.db.transaction(rollback: :always) do
      settings = Store.save('settings', Store.settings.merge('global_ids'=>[9]))
      changed = Store.save('hosts', @host.merge('enabled'=>false))
      assert_equal [changed, settings], Store.service_policy('hosts', id)
    end
    assert_equal [@host, Store.settings], Store.service_policy('hosts', id)
    Thread.new { Store.delete('hosts', id) }.value
    assert_nil Store.service_policy('hosts', id)
  end

  def test_basic_passwords_are_local_to_each_assigned_list
    second = Store.save('user_lists', @list.merge('id'=>nil,'name'=>'Other'))
    other = Store.save('members', @user.merge('id'=>nil,'list_id'=>second['id'],
                       'password_hash'=>Identity.password_hash('migrated secret A')))
    host = @host.merge('login'=>'basic', 'user_list_ids'=>[second['id']])
    assert_equal other, Identity.password_user(@scope, host, 'operator', 'migrated secret A')
    refute Identity.password_user(@scope, host, 'operator', PASSWORD)
    refute Identity.password_user(@scope, @host, 'operator', 'migrated secret A')
    host['user_list_ids'] << @list['id']
    assert_equal @user, Identity.password_user(@scope, host, 'operator', PASSWORD)
    assert_equal other, Identity.password_user(@scope, host, 'operator', 'migrated secret A')
    Store.save('user_lists', second.merge('enabled'=>false))
    refute Identity.password_user(@scope, host, 'operator', 'migrated secret A')
  end

  def test_retired_source_blocks_existing_sessions_and_stale_local_passwords
    token = Identity.issue(@scope,@host,@user)
    Store.save('user_lists', @list.merge('type'=>'unsupported','bind_password'=>'private'))
    refute Identity.permitted?(@scope,@host,@user)
    refute Identity.password_user(@scope,@host,'operator',PASSWORD)
    refute Identity.session(@scope,@host,token)
    list = Store.get('user_lists',@list['id'])
    assert_equal 'retired',list['type']
    refute list['enabled']
    refute list.key?('bind_password')
  end

  def test_duplicate_passwords_do_not_downgrade_totp
    second = Store.save('user_lists', @list.merge('id'=>nil,'name'=>'Other'))
    other = Store.save('members', @user.merge('id'=>nil,'list_id'=>second['id'],'totp_required'=>true))
    @host['user_list_ids'] << second['id']
    assert_equal other, Identity.password_user(@scope, @host, 'operator', PASSWORD)
  end

  def test_exempt_sessions_cannot_satisfy_higher_requirements
    host = @host.merge('login'=>'gui_totp','skip_otp'=>true)
    refute Identity.totp_required?(@scope, host, @user)
    assert Identity.totp_required?('admin', host, @owner.merge('totp_required'=>true))
    token = Identity.issue(@scope, host, @user)
    assert Identity.session(@scope, host, token)
    refute Identity.session(@scope, host.merge('skip_otp'=>false), token)
    host['login'] = 'totp'
    token = Identity.issue(@scope, host, nil)
    refute Identity.session(@scope, host.merge('skip_otp'=>false), token)
  end

  def test_totp_required_when_configured
    refute Identity.totp_required?('admin', {}, @owner)
    assert Identity.totp_required?('admin', {}, @owner.merge('totp_required'=>true))
    assert Identity.totp_required?('admin', {}, @owner.merge('totp_secret'=>'set'))
    assert Identity.totp_required?(@scope, @host.merge('login'=>'gui_totp'), @user)
    assert Identity.totp_required?(@scope, @host, @user.merge('totp_required'=>true))
  end

  def test_recovery_requires_enrollment_and_codes_are_single_use
    assert_raises(ArgumentError) { Identity.generate_recovery(@user) }
    user = @user.merge('totp_secret'=>Store.encrypt(Totp.random))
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
    seed = Totp.random
    code = Totp.new(seed).now
    assert Identity.accept_code(seed, code)
    refute Identity.accept_code(seed, code)
    refute Identity.accept_code(seed, '12345')
  end

  def test_membership_revocation_ends_remembered_session
    token = Identity.issue(@scope, @host, @user, remember: true)
    assert_equal @user, Identity.session(@scope, @host, token)[:user]
    refute Identity.session('admin', Store.settings, token)
    refute Identity.session(@scope, @host.merge('user_list_ids'=>[]), token)
    Store.save('user_lists', @list.merge('enabled'=>false))
    refute Identity.session(@scope, @host, token)
    Store.save('user_lists', @list)
    Store.delete('members', @user['id'])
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

  def test_challenge_atomically_replaces_the_same_binding
    first = Identity.challenge('same browser and operation')
    second = Identity.challenge('same browser and operation')
    other = Identity.challenge('different browser or operation')
    assert_equal 2, Store.db[:form_keys].count
    refute Store.db[:form_keys].where(id:first[:id]).any?
    assert Store.db[:form_keys].where(id:second[:id]).any?
    assert Store.db[:form_keys].where(id:other[:id]).any?
  end

  def test_basic_success_preserves_access_during_remote_account_throttle
    Store.save('hosts', @host.merge('login'=>'basic'))
    limits = AuthRoutes::FormLimits.new
    policy = PortalPolicy.new
    policy.define_singleton_method(:form_limits) { limits }
    data = {'scope'=>@scope, 'op'=>'check', 'peer'=>'192.0.2.21', 'tls'=>'1',
            'basic'=>Base64.strict_encode64("operator:#{PASSWORD}")}
    assert_equal 200, policy.call(data, access:true).first
    5.times { |i| limits.failure_budget(@scope,"192.0.2.#{i+1}",'operator','password',failed:true) }
    assert_equal 401, policy.call(data.merge('peer'=>'192.0.2.22'), access:true).first
    assert_equal 200, policy.call(data, access:true).first
    Store.save('locks','scope'=>@scope,'rule'=>data['peer'],'type'=>'soft')
    assert_equal 401, policy.call(data, access:true).first
  end

  def test_native_basic_auth_and_forced_change
    policy = Class.new(PortalPolicy) do
      def login_delay = nil
    end
    Store.save('hosts', @host.merge('login'=>'basic'))
    request = {'scope'=>@scope, 'op'=>'check', 'peer'=>'192.0.2.1', 'tls'=>'1'}
    assert_equal 401, policy.new.call(request, access: true).first
    request['basic'] = Base64.strict_encode64("operator:#{PASSWORD}")
    assert_equal 200, policy.new.call(request, access: true).first
    Store.save('members', @user.merge('force_change'=>true))
    status, headers = policy.new.call(request, access: true)
    assert_equal 403, status
    assert_equal 'change', headers['x-gate-redirect']
    Store.save('locks', 'type'=>'soft', 'scope'=>@scope, 'rule'=>'192.0.2.1')
    status, headers = policy.new.call(request, access: true)
    refute_equal 200, status
    refute headers['x-gate-redirect']
  end

  def test_basic_policy_uses_only_its_own_slots_and_releases_them_on_error
    Store.save('hosts', @host.merge('login'=>'basic'))
    data = {'scope'=>@scope, 'op'=>'check', 'peer'=>'192.0.2.1', 'tls'=>'1',
            'basic'=>Base64.strict_encode64("operator:#{PASSWORD}")}
    slots = AuthRoutes::BASIC_SLOTS
    policy = PortalPolicy.new
    check = lambda do |*|
      assert_equal 1, slots.size
      assert_empty AuthRoutes::MANAGEMENT.sign_ins
      assert_empty AuthRoutes::PORTAL.sign_ins
      raise IOError
    end
    policy.stub(:basic_sign_in, check) do
      assert_equal 503, policy.call(data, access: true).first
    end
    assert_empty slots
    slots.max.times { slots.push(true, true) }
    assert_equal 401, PortalPolicy.new.call(data, access: true).first
    assert_equal slots.max, slots.size
    slots.clear
    assert_equal 200, PortalPolicy.new.call(data, access: true).first
    assert_empty slots
  ensure
    slots&.clear
  end

  def test_policy_reader_sees_revocations_committed_by_another_connection
    Store.db.synchronize do
      assert Store.get('members'.b, @user['id'])['enabled']
      Thread.new { Store.save('members', @user.merge('enabled'=>false)) }.value
      refute Store.all('members'.b).first['enabled']
      refute Store.get('members', @user['id'])['enabled']
      assert Store.save('members', @user)['enabled']
    end
  end

  private

  def sealed(binding)
    seal_form_fields(Identity.challenge(binding), password: PASSWORD)
  end
end
