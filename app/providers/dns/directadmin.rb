# frozen_string_literal: true

class Certificates::DNSDirectadmin < Certificates::PanelDNS
  LABEL = 'DirectAdmin'
  FIELDS = %w[zone username password].freeze
  SLUG = 'directadmin'

  private

  def change(name, value, id)
    host = relative_name(name)
    record = JSON.generate(value)
    data = id ? {action: 'select', txtrecs0: "name=#{host}&value=#{record}"} :
                {action: 'add', type: 'TXT', name: host, value: record}
    r = api(:post, '/CMD_API_DNS_CONTROL', nil, basic(c(:username),c(:password)), form: data.merge(domain: zone), raw: true)
    check(URI.decode_www_form(r).to_h['error']=='0')
  end
end

Certificates.register('directadmin', Certificates::DNSDirectadmin)
