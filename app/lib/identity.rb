# frozen_string_literal: true

require 'openssl'
require 'base64'
require 'json'
require 'securerandom'
require 'argon2'
autoload :BCrypt, 'bcrypt'
require_relative 'totp'
require_relative 'store'
require_relative 'auth_form'
require_relative 'setup_token'

autoload :EnrollmentQR, File.expand_path('enrollment_qr', __dir__)

module Identity
  extend self
  DAY = 86_400
  SESSION = 12 * 3600
  REMEMBER = 90 * DAY # legacy upper bound
  DEFAULT_REMEMBER = 30 * DAY
  def remember_allowed?(scope)
    !scope.start_with?('streams:') && (scope != 'admin' || Store.settings['admin_remember'] == true)
  end

  def remember_duration
    Store.settings.fetch('remember_days', 30).to_i.clamp(1, 90) * DAY
  end

  def session_duration
    Store.settings.fetch('session_hours', 12).to_i.clamp(1, 24) * 3600
  end
  BOOT = SecureRandom.hex(16).freeze
  FORM_LIFETIME = 600
  CONFIRM_WINDOW = 300
  FORM_SECRET = SecureRandom.random_bytes(32).freeze
  private_constant :FORM_SECRET

  attr_reader :setup_tokens
  def digest(text) = OpenSSL::Digest::SHA256.hexdigest(text.to_s)
  def same?(a, b) = OpenSSL.fixed_length_secure_compare(digest(a), digest(b))

  def setup
    @dummy_hash ||= password_hash(SecureRandom.hex(32)).freeze
    @setup_tokens = SetupToken.new
    Store.db.create_table?(:identities) do
      String :verifier, primary_key: true
      String :scope, null: false
      Integer :uid, index: true
      String :fingerprint, null: false
      String :step, null: false
      String :pending
      String :boot
      Integer :expires, index: true
      Integer :confirmed_until
    end
    unless Store.db.schema(:identities).any? { |name,_| name == :confirmed_until }
      Store.db.alter_table(:identities) { add_column :confirmed_until, Integer }
    end
    Store.db.create_table?(:recovery_codes) do
      String :verifier, primary_key: true
      Integer :uid, null: false, index: true
      String :enrollment, null: false
    end
    Store.db.create_table?(:used_codes) do
      String :key, primary_key: true
      Integer :at, null: false
    end
    Store.db.create_table?(:form_keys) do
      String :id, primary_key: true
      String :binding, null: false
      String :private_key, null: false
      Integer :expires, index: true
    end
    Store.db.run('CREATE INDEX IF NOT EXISTS form_keys_by_binding ON form_keys(binding)')
    identities.exclude(boot: nil).exclude(boot: BOOT).delete # previous short sessions
    # Check current assignments in SQLite without decoding every host and
    # stream (including custom locations) into Ruby for every private asset.
    # Preserve numeric comparison: string IDs and object values do not match.
    services = Store.db[:records].where(kind: %w[hosts streams])
    assigned = services.where(Sequel.lit(<<~SQL, :$uid))
        json_type(payload, '$.manager_ids') IN ('array', 'integer', 'real')
        AND EXISTS (SELECT 1 FROM json_each(payload, '$.manager_ids') AS entry
                    WHERE entry.type IN ('integer', 'real') AND entry.value = ?)
      SQL
    @assignment = assigned.select(:id).limit(1).prepare(:select, :manager_assignment)
    scope = Sequel.join([:kind, ':', :id]).as(:scope)
    @all_scopes = services.select(scope).order(:kind, :id).prepare(:select, :service_scopes)
    @assigned_scopes = assigned.select(scope).order(:kind, :id).prepare(:select, :assigned_service_scopes)
    @session_query = identities.where(verifier: :$verifier, scope: :$scope).prepare(:select, :session_by_token)
    cleanup
  end

  def cleanup
    t = Time.now.to_i
    identities.where { expires <= t }.delete
    Store.db[:form_keys].where { expires <= t }.delete
    Store.db[:used_codes].where { at < t - 120 }.delete
  end

  def password_hash(password)
    unless password.is_a?(String) && password.length >= 10 && password.bytesize <= 512
      raise ArgumentError, 'Choose a password with at least 10 characters and at most 512 bytes.'
    end
    Argon2::Password.create(password, t_cost: 3, m_cost: 15, p_cost: 1)
  end

  def matches?(hash, password)
    return false unless password.is_a?(String) && password.bytesize.between?(1, 512)
    case hash
    when /\A\$argon2id\$/ then Argon2::Password.verify_password(password, hash)
    when /\A\$2[aby]\$/ then BCrypt::Password.new(hash) == password
    else false
    end
  rescue Argon2::ArgonHashFail, BCrypt::Errors::InvalidHash
    false
  end

  def usable_password_hash?(hash)
    hash.is_a?(String) && (hash.match?(/\A\$argon2id\$v=19\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+\/]+\$[A-Za-z0-9+\/]+\z/) || hash.match?(/\A\$2[aby]\$[0-9]{2}\$[.\/A-Za-z0-9]{53}\z/))
  end

  def manager?(user)
    user && !user.key?('list_id') && user['enabled'] &&
      (user['admin'] || (user['id'].is_a?(Integer) && !@assignment.call(uid:user['id']).empty?))
  end

  # The monitoring endpoint has already authenticated this management user.
  # Project current IDs only, with the same assignment predicate as manager?.
  def service_scopes(user)
    return [] if user.key?('list_id') || !user['enabled']
    if user['admin'] == true
      @all_scopes.call.map { |row| row[:scope] }
    elsif user['id'].is_a?(Integer)
      @assigned_scopes.call(uid:user['id']).map { |row| row[:scope] }
    else
      []
    end
  end

  def member_list(user)
    id = user&.dig('list_id')
    Store.get('user_lists', id) if id.is_a?(Integer)
  end

  def permitted?(scope, resource, user, list: nil)
    return manager?(user) if scope == 'admin'
    return false unless user && user['enabled'] && resource['enabled']
    return false unless Array(resource['user_list_ids']).include?(user['list_id'])
    list ||= member_list(user)
    list && list['enabled'] && %w[local ldap].include?(list['type'])
  end

  def password_user(scope, resource, username, password)
    return unless username.is_a?(String) && !username.empty?
    return unless password.is_a?(String) && password.bytesize.between?(1, 512)
    if scope == 'admin'
      user = Store.all('users').find { |u| u['username'] == username }
      if manager?(user) && usable_password_hash?(user['password_hash'])
        return upgrade_bcrypt('users', user, password) if matches?(user['password_hash'], password)
      else
        matches?(@dummy_hash, password)
      end
      return
    end

    # Every candidate belongs to exactly one list. A directory entry must bind
    # successfully even if a stale local verifier is present after a conversion.
    checked_local = false
    candidates = Store.all('members').select do |member|
      next false unless member['username'] == username
      list = member_list(member)
      next false unless list && permitted?(scope, resource, member, list:list)
      case list&.dig('type')
      when 'local'
        next false unless usable_password_hash?(member['password_hash'])
        checked_local = true
        matches?(member['password_hash'], password)
      when 'ldap'
        require_relative 'directory' unless defined?(Directory)
        Directory.valid?(list, username, password)
      else false
      end
    end
    matches?(@dummy_hash, password) unless checked_local
    # Prefer the stronger requirement for equally valid credentials. Two
    # conflicting mandatory actions without a common account fail closed.
    if candidates.length > 1
      otp = candidates.select { |member| totp_required?(scope, resource, member) }
      change = candidates.select { |member| member['force_change'] && member_list(member)['type'] == 'local' }
      candidates &= otp unless otp.empty?
      candidates &= change unless change.empty?
    end
    user = candidates.max_by { |member| member['totp_secret'].to_s.empty? ? 0 : 1 }
    upgrade_bcrypt('members', user, password)
  end

  # Preserve legacy bcrypt credentials longer than bcrypt's 72-byte input
  # boundary. For unambiguous successful local logins, replace the verifier
  # once, without imposing the new-password minimum on imported accounts.
  def upgrade_bcrypt(kind,user,password)
    return user unless user && user['password_hash'].to_s.match?(/\A\$2[aby]\$/) && password.bytesize <= 72
    return user if kind == 'members' && member_list(user)&.dig('type') != 'local'
    upgraded = Argon2::Password.create(password, t_cost:3, m_cost:15, p_cost:1)
    Store.db.transaction(mode: :immediate) do
      next unless Store.get(kind,user['id']) == user
      Store.save(kind,user.merge('password_hash'=>upgraded))
    end
  end

  def totp_required?(scope, resource, user)
    return user['totp_required'] || !user['totp_secret'].to_s.empty? if scope == 'admin'
    return false if resource['skip_otp'] == true
    resource['login'] == 'gui_totp' || (resource['login'] == 'gui' && user['totp_required'] == true)
  end

  # Verification returns the timestamp at the start of the matched time step.
  # An atomic update prevents concurrent replay across hosts and accounts.
  def accept_code(secret, code)
    return false unless code.to_s.match?(/\A[0-9]{6}\z/)
    stamp = Totp.new(secret).verify(code.to_s)
    return false unless stamp
    key = digest(secret)
    Store.db.transaction(mode: :immediate) do
      ds = Store.db[:used_codes]
      last = ds.where(key: key).get(:at)
      next false if last && last >= stamp
      ds.insert_conflict(target: :key, update: { at: stamp }).insert(key: key, at: stamp)
      true
    end
  end

  # Recovery is only available after a successful enrollment. Random 128-bit
  # codes are shown once and scoped to this exact encrypted TOTP enrollment.
  def generate_recovery(user)
    raise ArgumentError, 'Enroll first' if user['totp_secret'].to_s.empty?
    scope = { uid: user.fetch('id'), enrollment: digest(user.fetch('totp_secret')) }
    codes = Array.new(8) { SecureRandom.hex(16).scan(/.{8}/).join('-') }
    Store.db.transaction(mode: :immediate) do
      table = Store.db[:recovery_codes]
      table.where(uid: scope[:uid]).delete
      codes.each { |code| table.insert(scope.merge(verifier: digest(code.delete('-')))) }
    end
    codes
  end

  def accept_recovery(user, code)
    return false if user['totp_secret'].to_s.empty?
    value = code.to_s.delete('-').downcase
    return false unless value.match?(/\A[a-f0-9]{32}\z/)
    Store.db[:recovery_codes].where(uid: user.fetch('id'), enrollment: digest(user.fetch('totp_secret')),
                                    verifier: digest(value)).delete == 1
  end

  def identities = Store.db[:identities]

  def revoke(uid)
    Store.db[:api_tokens].where(uid: Integer(uid)).delete if Store.db.table_exists?(:api_tokens)
    count = identities.where(uid: Integer(uid)).delete
    Store.stream_access_changed if count.positive?
    count
  end

  def destroy(token, scope:)
    count = identities.where(verifier: digest(token), scope:scope).delete
    Store.stream_access_changed if count.positive? && scope.start_with?('streams:')
    count
  end

  # Invalidate on credentials or policy change even when sessions were not
  # explicitly revoked, e.g. after changing assignments through the API.
  def fingerprint(scope, resource, user, list: nil)
    user_fields = user&.values_at('username', 'password_hash', 'totp_secret', 'totp_required', 'force_change', 'admin')
    if scope != 'admin'
      # An exemption is evaluated on every request. A session issued without a
      # factor cannot be transferred to a client subject to that factor.
      policy = [resource['skip_otp'] == true, resource.values_at('login', 'totp_keys', 'domains',
                'auth_domain', 'user_list_ids'), list || member_list(user)]
      policy << resource['network_grant_ip'] if scope.start_with?('streams:') && resource['network_grant_ip']
    end
    digest(JSON.generate([scope, policy, user_fields]))
  end

  def issue(scope, resource, user, remember: false, step: 'active', pending: nil)
    token = SecureRandom.urlsafe_base64(32)
    remember &&= remember_allowed?(scope)
    ttl = step != 'active' ? 300 : (remember ? remember_duration : session_duration)
    identities.insert(verifier: digest(token), scope: scope, uid: user&.dig('id'),
                      fingerprint: fingerprint(scope, resource, user), step: step,
                      pending: pending && Store.encrypt(pending), boot: remember ? nil : BOOT,
                      expires: Time.now.to_i + ttl,
                      confirmed_until: scope == 'admin' && step == 'active' ? Time.now.to_i + CONFIRM_WINDOW : nil)
    token
  end

  def recently_confirmed?(row)
    row && row[:confirmed_until].to_i > Time.now.to_i
  end

  def confirm_credentials?(user, password, code)
    return false unless matches?(user['password_hash'], password)
    return true if user['totp_secret'].to_s.empty? && !user['totp_required']
    return false if user['totp_secret'].to_s.empty?
    accept_code(Store.decrypt(user['totp_secret']), code)
  end

  def confirm_session(token, user)
    now = Time.now.to_i
    identities.where(verifier: digest(token), scope:'admin', uid:user['id'], step:'active',
      fingerprint:fingerprint('admin',{},user)).where { expires > now }.update(confirmed_until:now + CONFIRM_WINDOW) == 1
  end

  def session(scope, resource, token)
    return unless token && token.bytesize == 43
    validate_session(scope,resource,digest(token))
  end

  def validate_session(scope,resource,verifier)
    row = @session_query.call(verifier:verifier.to_s.encode(Encoding::UTF_8), scope:scope.to_s.encode(Encoding::UTF_8)).first
    now = Time.now.to_i
    return unless row && row[:expires] > now && [nil, BOOT].include?(row[:boot])
    if row[:uid]
      user = Store.get(scope == 'admin' ? 'users' : 'members', row[:uid])
      list = member_list(user) unless scope == 'admin'
      return unless permitted?(scope, resource, user, list:list)
    else
      return if scope == 'admin' || !resource['enabled']
      return unless resource['login'] == 'totp' || (scope.start_with?('streams:') && resource['network_grant_ip'])
    end
    return unless same?(row[:fingerprint], fingerprint(scope, resource, user, list:list))
    return if !row[:boot] && !remember_allowed?(scope)
    row.merge(user: user)
  end

  # The operation, peer, browser nonce and session are provided by the caller.
  # Only Management holds the signing secret. Rendering a form creates no
  # database row or server-side session. The challenge is still one-use.
  def issue_form(binding)
    prefix = format('%08x', Time.now.to_i) + SecureRandom.hex(16)
    prefix + OpenSSL::HMAC.hexdigest('SHA256', FORM_SECRET, prefix + binding)
  end

  def valid_form?(binding, token)
    return false unless AuthForm::FORM_TOKEN.match?(token)
    age = Time.now.to_i - token[0, 8].to_i(16)
    return false unless age.between?(0, FORM_LIFETIME - 1)
    expected = OpenSSL::HMAC.hexdigest('SHA256', FORM_SECRET, token[0, 40] + binding)
    OpenSSL.fixed_length_secure_compare(expected, token[40, 64])
  end

  def challenge(binding)
    cleanup
    key = OpenSSL::PKey.generate_key('X25519')
    id = SecureRandom.hex(32)
    binding = digest(binding)
    expires_at = Time.now.to_i + 90
    private_key = Store.encrypt(Base64.strict_encode64(key.private_to_der))
    Store.db.transaction(mode: :immediate) do
      keys = Store.db[:form_keys]
      keys.where(binding: binding).delete
      keys.insert(id: id, binding: binding, private_key: private_key, expires: expires_at)
    end
    { id: id, public_key: Base64.strict_encode64(key.public_to_der) }
  end

  def unseal(binding, payload)
    row = Store.db.transaction(mode: :immediate) do
      ds = Store.db[:form_keys].where(id: payload.fetch('id').to_s, binding: digest(binding))
      found = ds.first
      ds.delete if found
      found
    end
    raise ArgumentError unless row && row[:expires] > Time.now.to_i
    decode = ->(name) { Base64.strict_decode64(payload.fetch(name)) }
    spki = decode.call('key')
    raise ArgumentError unless spki.bytesize == 44
    peer = OpenSSL::PKey.read(spki)
    raise ArgumentError unless peer.respond_to?(:oid) && peer.oid == 'X25519'
    sk = OpenSSL::PKey.read(Base64.strict_decode64(Store.decrypt(row[:private_key])))
    aes = OpenSSL::Cipher.new('aes-256-gcm').decrypt
    aes.key = OpenSSL::KDF.hkdf(sk.derive(peer), salt: row[:id], info: 'secure form submission', length: 32, hash: 'SHA256')
    aes.iv = decode.call('iv')
    bytes = decode.call('data')
    raise ArgumentError unless bytes.bytesize.between?(17, AuthForm::CIPHERTEXT_LIMIT)
    aes.auth_tag = bytes.byteslice(-16, 16)
    aes.auth_data = row[:id]
    AuthForm.object(aes.update(bytes.byteslice(0...-16)) + aes.final)
  rescue KeyError, TypeError, ArgumentError, OpenSSL::OpenSSLError, JSON::ParserError
    raise ArgumentError, 'Your secure form has expired. Reload the page and try again.'
  end
end
