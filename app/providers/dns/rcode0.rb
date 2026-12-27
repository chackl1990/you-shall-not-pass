# frozen_string_literal: true

class Certificates::DNSRcode0 < Certificates::NativeDNS
  LABEL = 'RcodeZero DNS'
  FIELDS = %w[zone api_token exclusive].freeze
  HOST = 'my.rcodezero.at'

  private

  def change(name, value, id)
    data = {name: name+'.', type: 'TXT', changetype: id ? 'delete' : 'update',
            ttl: 120, records: id ? [] : [{content: JSON.generate(value), disabled: false}]}
    check(api(:patch, "/api/v1/acme/zones/#{zone}/rrsets", [data])['status']=='ok')
  end
end

Certificates.register('rcode0', Certificates::DNSRcode0)
