# frozen_string_literal: true

require 'openssl'
require 'base64'
require 'json'
require 'securerandom'
require 'argon2'
require 'bcrypt'
require 'rotp'
require 'rqrcode'
require_relative 'store'

module Identity
  extend self
  DAY = 86_400
  SESSION = 12 * 3600
  REMEMBER = 90 * DAY
  SETUP_TOKEN = SecureRandom.urlsafe_base64(32).freeze
  BOOT = SecureRandom.hex(16).freeze

  def setup_token = SETUP_TOKEN
  def digest(text) = OpenSSL::Digest::SHA256.hexdigest(text.to_s)
  def same?(a, b) = OpenSSL.fixed_length_secure_compare(digest(a), digest(b))

  def setup
    Store.db.create_table?(:identities) do
      String :verifier, primary_key: true
      String :scope, null: false
      Integer :uid, index: true
      String :fingerprint, null: false
      String :step, null: false
      String :pending
      String :boot
      Integer :expires, index: true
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
    identities.exclude(boot: nil).exclude(boot: BOOT).delete # previous short sessions
    cleanup
  end

  def cleanup
    t = Time.now.to_i
    identities.where { expires <= t }.delete
    Store.db[:form_keys].where { expires <= t }.delete
    Store.db[:used_codes].where { at < t - 120 }.delete
  end

  def password_hash(password)
    unless password.is_a?(String) && password.length >= 12 && password.bytesize <= 512
      raise ArgumentError, 'Choose a password with at least 12 characters and at most 512 bytes.'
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
  rescue BCrypt::Errors::InvalidHash, Argon2::ArgonHashFail
    false
  end

  def manager?(user)
    user && user['enabled'] && (user['admin'] || %w[hosts streams].any? do |kind|
      Store.all(kind).any? { |record| Array(record['manager_ids']).include?(user['id']) }
    end)
  end

  def permitted?(scope, resource, user)
    return manager?(user) if scope == 'admin'
    return false unless user && user['enabled'] && resource['enabled']
    Array(resource['user_ids']).include?(user['id']) ||
      Array(resource['group_ids']).any? do |id|
        Array(Store.get('groups', id)&.dig('user_ids')).include?(user['id'])
      end
  end

  def password_user(scope, resource, username, password)
    user = Store.all('users').find { |u| u['username'] == username }
    return unless permitted?(scope, resource, user)
    specific = if scope != 'admin' && resource['login'] == 'basic'
                 Array(resource['basic_credentials']).find do |entry|
                   entry['username'] == username && (!entry.key?('user_id') || entry['user_id'] == user['id'])
                 end
               end
    user if matches?((specific || user)['password_hash'], password)
  end

  def totp_required?(scope, resource, user)
    return user['totp_required'] || !user['totp_secret'].to_s.empty? if scope == 'admin'
    resource['login'] == 'gui_totp' ||
      (resource['login'] == 'gui' && Array(resource['totp_user_ids']).include?(user['id']))
  end

  # ROTP returns the timestamp at the start of the matched time step.
  # An atomic update prevents concurrent replay across hosts and accounts.
  def accept_code(secret, code)
    return false unless code.to_s.match?(/\A[0-9]{6}\z/)
    stamp = ROTP::TOTP.new(secret).verify(code, drift_behind: 30, drift_ahead: 30)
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
    identities.where(uid: Integer(uid)).delete
  end

  def destroy(token)
    identities.where(verifier: digest(token)).delete
  end

  # Invalidate on credentials or policy change even when sessions were not
  # explicitly revoked, e.g. after changing assignments through the API.
  def fingerprint(scope, resource, user)
    user_fields = user&.values_at('username', 'password_hash', 'totp_secret', 'totp_required', 'force_change', 'admin')
    policy = resource.values_at('login', 'totp_user_ids', 'totp_keys', 'domains', 'auth_domain', 'basic_credentials')
    digest(JSON.generate([scope, policy, user_fields]))
  end

  def issue(scope, resource, user, remember: false, step: 'active', pending: nil)
    token = SecureRandom.urlsafe_base64(32)
    ttl = step != 'active' ? 300 : (remember ? REMEMBER : SESSION)
    identities.insert(verifier: digest(token), scope: scope, uid: user&.dig('id'),
                      fingerprint: fingerprint(scope, resource, user), step: step,
                      pending: pending && Store.encrypt(pending), boot: remember ? nil : BOOT,
                      expires: Time.now.to_i + ttl)
    token
  end

  def session(scope, resource, token)
    return unless token && token.bytesize == 43
    row = identities[verifier: digest(token), scope: scope]
    now = Time.now.to_i
    return unless row && row[:expires] > now && [nil, BOOT].include?(row[:boot])
    if row[:uid]
      user = Store.get('users', row[:uid])
      return unless permitted?(scope, resource, user)
    else
      return unless scope != 'admin' && resource['enabled'] && resource['login'] == 'totp'
    end
    return unless same?(row[:fingerprint], fingerprint(scope, resource, user))
    if !row[:boot] && row[:step] == 'active' && row[:expires] < now + REMEMBER - 3600
      identities.where(verifier: row[:verifier]).update(expires: now + REMEMBER)
    end
    row.merge(user: user)
  end

  # The operation, peer, browser nonce and session are provided by the caller.
  def challenge(binding)
    cleanup
    key = OpenSSL::PKey.generate_key('X25519')
    id = SecureRandom.hex(32)
    Store.db[:form_keys].insert(id: id, binding: digest(binding),
      private_key: Store.encrypt(Base64.strict_encode64(key.private_to_der)), expires: Time.now.to_i + 90)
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
    aes.key = OpenSSL::KDF.hkdf(sk.derive(peer), salt: row[:id], info: 'nrg/form/v1', length: 32, hash: 'SHA256')
    aes.iv = decode.call('iv')
    bytes = decode.call('data')
    raise ArgumentError unless bytes.bytesize.between?(17, 131_072)
    aes.auth_tag = bytes.byteslice(-16, 16)
    aes.auth_data = row[:id]
    obj = JSON.parse(aes.update(bytes.byteslice(0...-16)) + aes.final)
    raise ArgumentError unless obj.is_a?(Hash) && obj.values.all? { |v| v.is_a?(String) }
    obj
  rescue KeyError, TypeError, ArgumentError, OpenSSL::OpenSSLError, JSON::ParserError
    raise ArgumentError, 'Your secure form has expired. Reload the page and try again.'
  end
end
