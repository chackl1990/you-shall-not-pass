# frozen_string_literal: true

class Certificates::DNSTimeweb < Certificates::NativeDNS
  LABEL = 'Timeweb Cloud'
  FIELDS = %w[zone api_token].freeze
  HOST = 'api.timeweb.cloud'

  private

  def change(name, value, id)
    path = "/api/v2/domains/#{name}/dns-records"
    return api(:delete, "#{path}/#{record_id(id)}") if id
    record_id(api(:post, path, {type: 'TXT', value: value}).dig('dns_record', 'id'))
  end
end

Certificates.register('timeweb', Certificates::DNSTimeweb)
