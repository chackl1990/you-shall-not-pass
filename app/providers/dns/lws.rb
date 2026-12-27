# frozen_string_literal: true

class Certificates::DNSLws < Certificates::NativeDNS
  LABEL = 'LWS'
  FIELDS = %w[zone username api_key].freeze
  HOST = 'api.lws.net'

  private

  def change(name, value, id)
    path = "/v1/domain/#{zone}/zdns"
    headers = {'X-Auth-Login'=>c(:username),'X-Auth-Pass'=>c(:api_key)}
    record = {name: relative_name(name), type: 'TXT', value: value, ttl: 300}
    return api(:post,path,record,headers) unless id
    r = api(:get,path,nil,headers)
    rows = r.is_a?(Array) ? r : r.values_at('records','data','zdns','result').find { |a| a.is_a?(Array) }
    check(rows)
    matches = rows.select do |row|
      (row['name'] || row['host'] || row['hostname'])==record[:name] &&
        (row['type'] || row['record_type'])=='TXT' && (row['value'] || row['content'] || row['target'])==value
    end
    check(matches.one?)
    api(:delete,path,{id: Integer(matches.first['id'] || matches.first['record_id'])},headers)
  end
end

Certificates.register('lws', Certificates::DNSLws)
