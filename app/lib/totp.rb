# frozen_string_literal: true

require 'openssl'
require 'securerandom'
require 'uri'

# RFC 4648 Base32 and RFC 6238, compatible with existing six-digit enrollments.
class Totp
  ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  STEP = 30

  def self.random
    SecureRandom.random_bytes(20).unpack1('B*').scan(/.{5}/).map { |bits| ALPHABET[bits.to_i(2)] }.join
  end

  def self.uri(secret, label, issuer: 'Authenticator')
    label = URI.encode_www_form_component(label).gsub('+', '%20')
    "otpauth://totp/#{issuer}:#{label}?" + URI.encode_www_form(secret: secret, issuer: issuer)
  end

  def initialize(secret)
    raise ArgumentError, 'Invalid TOTP secret' unless /\A[a-z2-7]{8,128}=*\z/i.match?(secret)
    bits = secret.upcase.delete('=').each_char.map { |char| ALPHABET.index(char).to_s(2).rjust(5,'0') }.join
    @key = [bits[0, bits.size / 8 * 8]].pack('B*')
  end

  def at(seconds)
    mac = OpenSSL::HMAC.digest('SHA1', @key, [seconds.to_i / STEP].pack('Q>'))
    number = mac.unpack1('N', offset: mac.getbyte(-1) & 15) & 0x7fffffff
    format('%06d', number % 1_000_000)
  end

  def now = at(Time.now.to_i)

  def verify(code, seconds: Time.now.to_i)
    return unless code.is_a?(String) && /\A[0-9]{6}\z/.match?(code)
    current = seconds - seconds % STEP
    match = nil
    [current - STEP, current, current + STEP].each do |stamp|
      match = stamp if OpenSSL.fixed_length_secure_compare(at(stamp), code)
    end
    match
  end
end
