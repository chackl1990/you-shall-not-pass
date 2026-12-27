# frozen_string_literal: true

class Certificates::DNSEurodns < Certificates::NativeDNS
  LABEL = 'EuroDNS'
  FIELDS = %w[zone app_id api_key exclusive].freeze
  HOST = 'rest-api.eurodns.com'

  private

  def change(name, value, id)
    path = "/dns-zones/#{zone}"
    headers = {'X-APP-ID'=>c(:app_id),'X-API-KEY'=>c(:api_key)}
    before = api(:get,path,nil,headers)
    rows = before.fetch('records')
    check(rows.is_a?(Array))
    rr = {'type'=>'TXT','host'=>relative_name(name),'ttl'=>600,'rdata'=>value}
    matches = rows.select { |row| row.values_at('host','type','rdata') == rr.values_at('host','type','rdata') }
    check(id ? matches.one? : matches.empty?)
    after = before.merge('records'=>id ? rows-matches : rows+[rr])
    check(api(:post,path+'/check',after,headers).dig('report','isValid') == true)
    check(api(:get,path,nil,headers) == before)
    check(!api(:put,path,after,headers)['errors'])
  end
end

Certificates.register('eurodns', Certificates::DNSEurodns)
