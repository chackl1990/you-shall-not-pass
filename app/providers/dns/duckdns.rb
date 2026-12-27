# frozen_string_literal: true

class Certificates::DNSDuckdns < Certificates::NativeDNS
  LABEL = 'Duck DNS'
  FIELDS = %w[zone api_token exclusive].freeze
  HOST = 'www.duckdns.org'

  private

  def change(name, value, id)
    check(/\A[a-z0-9-]+\.duckdns\.org\z/.match?(zone))
    data = {domains: zone.split('.').first, token: c(:api_token), txt: id ? '' : value}
    data[:clear] = 'true' if id
    check(api(:get, query('/update', data), nil, {}, raw: true).strip == 'OK')
  end
end

Certificates.register('duckdns', Certificates::DNSDuckdns)
