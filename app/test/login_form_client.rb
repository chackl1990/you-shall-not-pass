# frozen_string_literal: true

require 'base64'
require 'json'
require 'openssl'

# Read server-issued values from the page and submit the same envelope as auth.js.
module LoginFormClient
  def action_hash
    @action_hash ||= Identity.password_hash('action-password')
  end

  def action_proof(token, path, action = '', ip: '192.0.2.1', password: 'action-password', code: '')
    binding = JSON.generate(['admin', ip, 'a'*64, token, '/action-confirmation', Store.settings['login'], nil])
    JSON.generate(seal_form_fields(Identity.challenge(binding), path:path, action:action, password:password, code:code))
  end

  def login_form_token(page)
    token = page.body[/name="_form" value="([a-f0-9]{104})"/, 1]
    refute_nil token, 'Missing login form token'
    token
  end

  def seal_form_fields(info, fields)
    info = info.transform_keys(&:to_s)
    id = info.fetch('id')
    pair = OpenSSL::PKey.generate_key('X25519')
    server = OpenSSL::PKey.read(Base64.strict_decode64(info.fetch('public_key')))
    cipher = OpenSSL::Cipher.new('aes-256-gcm').encrypt
    cipher.key = OpenSSL::KDF.hkdf(pair.derive(server), salt: id, info: 'secure form submission', length: 32, hash: 'SHA256')
    iv = cipher.random_iv
    cipher.auth_data = id
    bytes = cipher.update(JSON.generate(fields)) + cipher.final + cipher.auth_tag
    { 'id'=>id, 'key'=>Base64.strict_encode64(pair.public_to_der),
      'iv'=>Base64.strict_encode64(iv), 'data'=>Base64.strict_encode64(bytes) }
  end
end
