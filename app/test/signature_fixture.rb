# frozen_string_literal: true

require_relative '../lib/update_signature'

module SignatureFixture
  # Generated in test memory. Never a production private key or fixture key.
  KEY = OpenSSL::PKey.generate_key('ED25519')
  PUBLIC = OpenSSL::PKey.read(KEY.public_to_pem)

  def run(*)
    UpdateSignature.stub(:key, PUBLIC) { super }
  end

  def signed_proof(sha, bodies)
    payload = JSON.generate('repository'=>UpdateSignature::REPOSITORY, 'commit'=>sha,
      'files'=>bodies.transform_values { |bytes| Digest::SHA256.hexdigest(bytes) })
    {'manifest'=>Base64.strict_encode64(payload), 'signature'=>Base64.strict_encode64(KEY.sign(nil,payload))}
  end
end
