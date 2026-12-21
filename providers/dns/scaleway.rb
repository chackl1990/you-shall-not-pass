# frozen_string_literal: true

class Certificates::Scaleway < Certificates::DNSProvider
  LABEL = 'Scaleway'
  FIELDS = %w[secret_key zone].freeze
  HOST = 'api.scaleway.com'

  def create_txt(name, value)
    record = { name: relative_name(name), type: 'TXT', data: JSON.generate(value) }
    change(add: { records: [record.merge(ttl: 300)] })
    record
  end

  def delete_txt(record)
    # Include data in id_fields to preserve other TXT records at this name.
    change(delete: { id_fields: record })
  end

  private

  def change(operation)
    request(Net::HTTP::Patch, "/domain/v2beta1/dns-zones/#{zone}/records",
            headers: { 'X-Auth-Token' => @credentials.fetch('secret_key') }, body: { changes: [operation] })
  end
end

Certificates.register('scaleway', Certificates::Scaleway)
