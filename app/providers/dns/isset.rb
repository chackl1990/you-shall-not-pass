# frozen_string_literal: true

class Certificates::DNSIsset < Certificates::NativeDNS
  LABEL = 'Isset'
  FIELDS = %w[zone api_token domain_id].freeze
  HOST = 'customer.isset.net'

  private

  def change(name, value, id)
    path = '/api/dnsRecord'
    data = {name: name, type: 'TXT', content: value}
    return api(:post, path, data.merge(powerDnsDomain: Integer(c(:domain_id)), ttl: 60)) unless id
    row = api(:get,query(path,data))
    check(row['name']==name && row['type']=='TXT' && row['content']==value)
    api(:delete, "#{path}/#{record_id(row['id'])}")
  end
end

Certificates.register('isset', Certificates::DNSIsset)
