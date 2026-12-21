# frozen_string_literal: true

class Certificates::Gandi < Certificates::DNSProvider
  LABEL = 'Gandi LiveDNS'
  FIELDS = %w[api_token zone].freeze
  HOST = 'api.gandi.net'

  def create_txt(name, value)
    quoted = JSON.generate(value)
    request(Net::HTTP::Patch, endpoint(name), headers: bearer, body: { add_rrset_values: [quoted] })
    [name, quoted]
  end

  def delete_txt(record)
    name, quoted = record
    request(Net::HTTP::Patch, endpoint(name), headers: bearer, body: { remove_rrset_values: [quoted] })
  end

  private

  def endpoint(name)
    owner = relative_name(name)
    raise ArgumentError, 'Invalid ACME challenge name' unless /\A_acme-challenge(?:\.[a-z0-9-]+)*\z/.match?(owner)
    "/v5/livedns/domains/#{zone}/records/#{owner}/TXT"
  end
end

Certificates.register('gandi', Certificates::Gandi)
