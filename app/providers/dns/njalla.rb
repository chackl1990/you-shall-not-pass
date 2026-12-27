# frozen_string_literal: true

class Certificates::DNSNjalla < Certificates::NativeDNS
  LABEL = 'Njalla'
  FIELDS = %w[zone api_token].freeze
  HOST = 'njal.la'

  private

  def change(name, value, id)
    params = id ? {id: record_id(id)} : {name: relative_name(name), content: value, type: 'TXT', ttl: 300}
    body = {method: id ? 'remove-record' : 'add-record', params: params.merge(domain: zone)}
    r = api(:post, '/api/1/', body, {'Authorization'=>"Njalla #{c(:api_token)}"})
    check(!r['error'] && r.key?('result'))
    record_id(r.dig('result', 'id')) unless id
  end
end

Certificates.register('njalla', Certificates::DNSNjalla)
