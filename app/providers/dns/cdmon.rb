# frozen_string_literal: true

class Certificates::DNSCdmon < Certificates::NativeDNS
  LABEL = 'CDmon'
  FIELDS = %w[zone api_key].freeze
  HOST = 'api-domains.cdmon.services'

  private

  def change(name, value, id)
    data = {type: 'TXT', domain: zone, value: value, host: relative_name(name)}
    data[:ttl] = 120 unless id
    path = "/api-domains/dnsrecords/#{id ? 'delete' : 'create'}"
    check(api(:post, path, {data: data}, {'apikey'=>c(:api_key)})['status'] == 'ok')
  end
end

Certificates.register('cdmon', Certificates::DNSCdmon)
