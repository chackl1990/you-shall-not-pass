# frozen_string_literal: true

class Certificates::DNSEasydns < Certificates::NativeDNS
  LABEL = 'easyDNS'
  FIELDS = %w[zone api_token api_key].freeze
  HOST = 'rest.easydns.net'

  private

  def change(name, value, id)
    auth = basic(c(:api_token), c(:api_key))
    path = '/zones/records/'
    return api(:delete, "#{path}#{zone}/#{record_id(id)}?format=json", nil, auth) if id
    data = {domain: zone, host: relative_name(name), type: 'TXT', ttl: '300', prio: '0', rdata: value}
    r = api(:put, "#{path}add/#{zone}/TXT?format=json", data, auth)
    check(!r['error'])
    record_id(r.dig('data','id'))
  end
end

Certificates.register('easydns', Certificates::DNSEasydns)
