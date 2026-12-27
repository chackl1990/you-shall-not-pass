# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative '../nginx/relay'
require_relative 'signature_fixture'

class SecurityHardeningTest < GateTest
  include SignatureFixture
  def setup
    super
    @admin = Store.save('users', 'username'=>'administrator','enabled'=>true,'admin'=>true,
      'password_hash'=>Identity.password_hash('correct-password'))
    @manager = Store.save('users', 'username'=>'manager','enabled'=>true)
  end

  def test_manager_cannot_claim_names_certs_or_ports
    host = Store.save('hosts','type'=>'proxy','domains'=>['assigned.test'],'manager_ids'=>[@manager['id']])
    stream = Store.save('streams','incoming_port'=>20000,'auth_domain'=>'stream.test','manager_ids'=>[@manager['id']])
    {'domains'=>['private.other.test'],'certificate_id'=>9}.each do |key,value|
      assert_raises(Management::Forbidden) { Management.save('hosts',{'id'=>host['id'],key=>value},@manager) }
    end
    {'incoming_port'=>20001,'auth_domain'=>'private.test','certificate_id'=>1}.each do |key,value|
      assert_raises(Management::Forbidden) { Management.save('streams',{'id'=>stream['id'],key=>value},@manager) }
    end
  end

  def test_ipv6_budget_is_temporary_and_shared_by_prefix_account_and_service
    limits = AuthRoutes::FormLimits.new
    assert_equal '2001:db8:1::/64', Access.rate_address('2001:db8:1::123')
    assert_equal '192.0.2.1', Access.rate_address('::ffff:192.0.2.1')
    clock = 100.0
    Process.stub(:clock_gettime, ->(*) { clock }) do
      5.times { |i| limits.failure_budget('hosts:1',"2001:db8:1::#{i+1}",'unknown','password',failed:true) }
      assert_equal 60, limits.failure_budget('hosts:1','2001:db8:1::123','other','password')
      assert_equal 60, limits.failure_budget('hosts:1','192.0.2.8','UNKNOWN','password')
      refute limits.failure_budget('hosts:2','192.0.2.8','UNKNOWN','password')
      refute limits.failure_budget('admin','192.0.2.8','unknown','password')
      refute limits.failure_budget('hosts:1','192.0.2.8','unknown','otp')
      clock += 61
      refute limits.failure_budget('hosts:1','2001:db8:1::123','unknown','password')
    end
    assert_empty Store.all('locks')
  end

  def test_known_network_only_relaxes_its_own_temporary_account_budget
    limits = AuthRoutes::FormLimits.new
    clock = 123.0
    Process.stub(:clock_gettime, ->(*) { clock }) do
      scope = 'hosts:12'
      6.times { |i| limits.remember_success(scope, "2001:db8:#{i}::1", 'alice') }
      fail_account = lambda do |service, stage|
        5.times { |i| limits.failure_budget(service, "192.0.2.#{i+1}", 'alice', stage, failed:true) }
      end
      fail_account.call(scope, 'password')
      assert limits.failure_budget(scope,'2001:db8::1','alice','password')
      refute limits.failure_budget(scope,'2001:db8:5::2','ALICE','password')
      refute limits.failure_budget('streams:12','192.0.2.2','alice','password')
      fail_account.call('streams:12', 'password')
      assert limits.failure_budget('streams:12','2001:db8:5::2','alice','password')
      fail_account.call(scope, 'confirmation')
      assert limits.failure_budget(scope,'2001:db8:5::2','alice','confirmation')
      5.times { limits.failure_budget(scope,'2001:db8:5::2','alice','password',failed:true) }
      assert limits.failure_budget(scope,'2001:db8:5::2','alice','password')
      clock += 86_400
      fail_account.call(scope, 'password')
      assert limits.failure_budget(scope,'2001:db8:5::2','alice','password')
    end
  end

  def test_totp_only_five_second_failures_then_persistent_lock_even_with_valid_code
    Store.save('settings', Store.settings.merge('login_delay'=>30))
    secret = Totp.random
    handler = Class.new do
      include AuthRoutes
      attr_accessor :code
      def initialize(secret)
        @scope, @ip = 'hosts:887', '192.0.2.88'
        @resource = {'login'=>'totp','totp_keys'=>[{'secret'=>Store.encrypt(secret)}]}
        @params = {}
        @req = Rack::Request.new(Rack::MockRequest.env_for('/',method:'POST'))
        @limits = AuthRoutes::FormLimits.new
      end
      def form_limits = @limits
      def ticket = nil
      def sealed_fields(*) = {'code'=>code}
      def auth_page(*) = :rejected
      def issue_login(*) = :accepted
    end.new(secret)
    clock = 123.0
    Process.stub(:clock_gettime, ->(*) { clock }) do
      totp = Totp.new(secret)
      handler.code = (0..5).map { |i| format('%06d',i) }.find { |code| !totp.verify(code) }
      5.times do |index|
        assert_nil handler.login_wait
        assert_equal :rejected, handler.login_route
        assert_equal 5, handler.login_wait
        assert_nil Access.lock('hosts:887','192.0.2.88') if index < 4
        clock += 5
      end
      clock += 86_400
      assert_equal :soft, Access.lock('hosts:887','192.0.2.88')
      handler.code = totp.now
      assert_equal :rejected, handler.login_route
      assert Identity.accept_code(secret, handler.code), 'A locked request must not consume a valid code'
    end
  end

  def test_unknown_disabled_and_unassigned_names_check_dummy
    known = Store.save('users','username'=>'disabled','enabled'=>false,'admin'=>true,'password_hash'=>@admin['password_hash'])
    count = 0
    verifier = ->(hash,password) { count += 1; refute_equal @admin['password_hash'],hash; false }
    Identity.stub(:matches?,verifier) do
      refute Identity.password_user('admin',{},'unknown','wrong')
      refute Identity.password_user('admin',{},known['username'],'wrong')
      refute Identity.password_user('admin',{},@manager['username'],'wrong')
    end
    assert_equal 3,count
  end

  def test_confirmation_is_bound_and_expires_and_session_does_not_slide
    first = Identity.issue('admin',{},@admin)
    second = Identity.issue('admin',{},@admin)
    Identity.identities.update(confirmed_until:Time.now.to_i - 1)
    refute Identity.recently_confirmed?(Identity.session('admin',{},first))
    assert Identity.confirm_session(first,@admin)
    assert Identity.recently_confirmed?(Identity.session('admin',{},first))
    refute Identity.recently_confirmed?(Identity.session('admin',{},second))
    assert Identity.confirm_credentials?(@admin,'correct-password',nil)
    refute Identity.confirm_credentials?(@admin,'incorrect',nil)
    Store.save('settings',Store.settings.merge('admin_remember'=>true))
    token = Identity.issue('admin',{},@admin,remember:true)
    expiration = Identity.session('admin',{},token)[:expires]
    Identity.session('admin',{},token)
    assert_equal expiration, Identity.session('admin',{},token)[:expires]
    assert_nil Identity.session('admin',{},'unknown')
  end

  def test_absolute_api_lifetime_and_confirmation_not_renewed
    token = ApiTokens.issue(@admin).fetch(:token)
    row = ApiTokens.table[verifier:Identity.digest(token)]
    ApiTokens.table.where(verifier:row[:verifier]).update(confirmed_until:Time.now.to_i-1)
    rotated = ApiTokens.rotate(token).fetch(:token)
    next_row = ApiTokens.table[verifier:Identity.digest(rotated)]
    assert_equal row[:absolute_expires],next_row[:absolute_expires]
    refute Identity.recently_confirmed?(next_row)
    refute ApiTokens.lookup(token)
  end

  def test_signed_app_staging_rejects_modified_signature_commit_and_content
    root = File.join(@tmp,'app')
    Dir.mkdir(root)
    files = UpdateFiles.new(root)
    sha = 'a' * 40
    body = UpdateFiles::REQUIRED.to_h { |path| [path, path == '.ruby-version' ? RUBY_VERSION : path] }
    manifest = body.transform_values { |bytes| files.digest(bytes) }
    proof = signed_proof(sha,body)
    refute_nil UpdateSignature.verify(proof,sha,manifest.keys)
    assert_raises(UpdateSignature::Invalid) { UpdateSignature.verify(proof,'b'*40,manifest.keys) }
    assert_raises(UpdateSignature::Invalid) { UpdateSignature.verify(proof,sha,manifest.keys.drop(1)) }
    assert_raises(UpdateFiles::Invalid) { files.stage(sha,manifest,proof:proof.merge('signature'=>Base64.strict_encode64('x'*64))) { |p| body.fetch(p) } }
    bad = body.merge('lib/app.rb'=>'different source')
    assert_raises(UpdateFiles::Invalid) { files.stage(sha,bad.transform_values { |bytes| files.digest(bytes) },proof:proof) { |p| bad.fetch(p) } }
    files.stage(sha,manifest,proof:proof) { |p| body.fetch(p) }
    plan = files.pending
    plan.delete('proof')
    File.write(File.join(root,'.ysnp-next','manifest.json'),JSON.generate(plan))
    assert_raises(UpdateFiles::Invalid) { files.activate }
  end

  def test_stream_ipv6_client_and_service_quotas
    relay = Relay.new { true }
    record = {'id'=>1,'connection_limit'=>2,'client_connection_limit'=>1}
    listener = Relay::Listener.new(nil,record,'tcp',nil)
    peer = Addrinfo.tcp('2001:db8:1::1',10000)
    second = Addrinfo.tcp('2001:db8:1::2',10001)
    third = Addrinfo.tcp('2001:db8:2::1',10002)
    assert relay.send(:quota_available?,listener,peer)
    one = Relay::Flow.new(listener,nil,peer)
    relay.send(:count_flow,one,1)
    refute relay.send(:quota_available?,listener,second)
    assert relay.send(:quota_available?,listener,third)
    two = Relay::Flow.new(listener,nil,third)
    relay.send(:count_flow,two,1)
    refute relay.send(:quota_available?,listener,Addrinfo.tcp('192.0.2.1',10003))
    relay.send(:count_flow,one,-1)
    assert relay.send(:quota_available?,listener,second)
  end
end
