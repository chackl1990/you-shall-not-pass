# frozen_string_literal: true

class Certificates::DNSTransip < Certificates::NativeDNS
  LABEL = 'TransIP'
  FIELDS = %w[zone username private_key_base64].freeze
  HOST = 'api.transip.nl'

  private

  def change(name, value, id)
    key = OpenSSL::PKey.read(c(:private_key_base64).unpack1('m0'))
    check(key.is_a?(OpenSSL::PKey::RSA) && key.private?)
    payload = JSON.generate(login: c(:username), nonce: SecureRandom.hex(16), read_only: false,
                            expiration_time: '10 minutes', global_key: false)
    sig = [key.sign('SHA512',payload)].pack('m0')
    token = api(:post, '/v6/auth', nil, {'Signature'=>sig}, wire: payload).fetch('token')
    row = {name: relative_name(name), type: 'TXT', content: value, expire: 60}
    api(id ? :delete : :post, "/v6/domains/#{zone}/dns", {dnsEntry: row}, {'Authorization'=>"Bearer #{token}"})
  end
end

Certificates.register('transip', Certificates::DNSTransip)
