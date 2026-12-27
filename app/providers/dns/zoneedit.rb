# frozen_string_literal: true

class Certificates::DNSZoneedit < Certificates::NativeDNS
  LABEL = 'ZoneEdit'
  FIELDS = %w[zone username api_token].freeze
  HOST = 'dynamic.zoneedit.com'

  private

  def change(name, value, id)
    path = query("/txt-#{id ? 'delete' : 'create'}.php", host: name, rdata: value)
    r = api(:get, path, nil, basic(c(:username), c(:api_token)), raw: true)
    check(r.include?('<SUCCESS CODE="200"'))
  end
end

Certificates.register('zoneedit', Certificates::DNSZoneedit)
