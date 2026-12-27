# frozen_string_literal: true

class Certificates::DNSHostingnl < Certificates::NativeDNS
  LABEL = 'Hosting.nl'
  FIELDS = %w[zone api_key].freeze
  HOST = 'api.hosting.nl'

  private

  def change(name, value, id)
    data = id ? {id: record_id(id)} : {name: name, type: 'TXT', ttl: 120, content: JSON.generate(value)}
    r = api(id ? :delete : :post, "/domains/#{zone}/dns", [data], {'API-TOKEN'=>c(:api_key)})
    check(r['success'] == true)
    return if id
    check(r['data'].is_a?(Array) && r['data'].one?)
    record_id(r.dig('data', 0, 'id'))
  end
end

Certificates.register('hostingnl', Certificates::DNSHostingnl)
