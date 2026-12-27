# frozen_string_literal: true

require 'openssl'
require 'json'
require 'digest/sha2'

# The installed public key stays outside the downloaded application.
# Only the signing job needs the private key. The gateway never receives it.
module UpdateSignature
  extend self
  KEY_PATH = '/etc/ysnp-update-signing.pub'
  REPOSITORY = 'chackl1990/you-shall-not-pass'
  SHA256 = /\A[0-9a-f]{64}\z/
  MAX_PROOF = 512 * 1024
  class Invalid < StandardError; end

  def unsigned_main? = ENV['YSNP_ALLOW_UNSIGNED_MAIN'] == '1'

  def key
    pem = File.binread(KEY_PATH, 4096)
    public_key = OpenSSL::PKey.read(pem)
    raise Invalid unless public_key.oid == 'ED25519' && public_key.public_to_pem == pem
    public_key
  rescue SystemCallError, OpenSSL::OpenSSLError, NoMethodError
    raise Invalid, 'Install the trusted public update-signing key.'
  end

  def verify(proof, sha, paths)
    if proof == {'mode'=>'unsigned-main'}
      raise Invalid, 'Unsigned main updates are disabled.' unless unsigned_main?
      return nil
    end
    raise Invalid unless proof.is_a?(Hash) && proof.keys.sort == %w[manifest signature] &&
                         proof.values.all? { |v| v.is_a?(String) && v.bytesize <= MAX_PROOF * 2 }
    data = proof.fetch('manifest').unpack1('m0')
    sig = proof.fetch('signature').unpack1('m0')
    raise Invalid unless data.bytesize <= MAX_PROOF && sig.bytesize == 64 && key.verify(nil, sig, data)
    manifest = JSON.parse(data)
    raise Invalid unless manifest.is_a?(Hash) && manifest.keys.sort == %w[commit files repository] &&
                         manifest['repository'] == REPOSITORY && manifest['commit'] == sha
    hashes = manifest['files']
    raise Invalid unless hashes.is_a?(Hash) && hashes.keys.sort == paths.sort &&
                         hashes.values.all? { |hash| hash.is_a?(String) && SHA256.match?(hash) }
    hashes
  rescue ArgumentError, KeyError, TypeError, JSON::ParserError, OpenSSL::OpenSSLError
    raise Invalid
  end
end
