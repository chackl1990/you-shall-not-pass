# frozen_string_literal: true

class Certificates::DNSRegru < Certificates::NativeDNS
  LABEL = 'REG.RU'
  FIELDS = %w[zone username password].freeze
  HOST = 'api.reg.ru'

  private

  def change(name, value, id)
    data = {domains: [{dname: zone}], subdomain: relative_name(name), output_content_type: 'plain'}
    data.merge!(id ? {record_type: 'TXT', content: value} : {text: value})
    form = {username: c(:username), password: c(:password), input_format: 'json', input_data: JSON.generate(data)}
    path = "/api/regru2/zone/#{id ? 'remove_record' : 'add_txt'}"
    r = api(:post, path, nil, {}, form: form)
    check(r['result']=='success' && r.dig('answer','domains',0,'result')=='success')
  end
end

Certificates.register('regru', Certificates::DNSRegru)
