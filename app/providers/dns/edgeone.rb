# frozen_string_literal: true

class Certificates::DNSEdgeone < Certificates::TencentDNS
  LABEL = 'Tencent EdgeOne'
  FIELDS = %w[zone secret_id secret_key zone_id].freeze
  HOST = 'teo.intl.tencentcloudapi.com'

  private

  def change(name, value, id)
    z = record_id(c(:zone_id))
    return rpc('DeleteDnsRecords', ZoneId: z, RecordIds: [id]) if id
    record_id(rpc('CreateDnsRecord', ZoneId: z, Name: name, Type: 'TXT', Content: value, TTL: 60)['RecordId'])
  end
end

Certificates.register('edgeone', Certificates::DNSEdgeone)
