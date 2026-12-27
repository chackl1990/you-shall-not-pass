# frozen_string_literal: true

class Certificates::DNSDnspod < Certificates::NativeDNS
  LABEL = 'DNSPod.cn'
  FIELDS = %w[zone login_token].freeze
  HOST = 'dnsapi.cn'

  private

  def change(name, value, id)
    data = {login_token: c(:login_token), format: 'json', domain: zone}
    data.merge!(id ? {record_id: record_id(id)} : {sub_domain: relative_name(name), record_type: 'TXT',
                 record_line: '默认', value: value, ttl: 600})
    r = api(:post, id ? '/Record.Remove' : '/Record.Create', nil, {'User-Agent'=>'DNS01/1.0'}, form: data)
    check(r.dig('status','code').to_s == '1')
    record_id(r.dig('record','id')) unless id
  end
end

Certificates.register('dnspod', Certificates::DNSDnspod)
