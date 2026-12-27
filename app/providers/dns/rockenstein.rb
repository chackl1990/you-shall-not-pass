# frozen_string_literal: true

class Certificates::DNSRockenstein < Certificates::NativeDNS
  LABEL = 'rockenstein'
  FIELDS = %w[zone api_token exclusive].freeze
  HOST = 'api.rox.net'

  private

  def change(name, value, id)
    path = "/api/dns/zone/#{zone}."
    headers = {'X-AUTH-TOKEN'=>c(:api_token)}
    data = {'name'=>name+'.','type'=>'TXT'}
    rows = api(:get,path,nil,headers).fetch('rrsets').select { |r| r.slice('name','type')==data }
    check(id ? rows.one? && rows.first.fetch('records').map { |r| r['content'] }==[JSON.generate(value)] : rows.empty?)
    data.merge!(ttl: 60, changetype: id ? 'DELETE' : 'REPLACE', records: id ? [] : [{content: JSON.generate(value)}])
    api(:patch,path,data,headers,raw:true)
  end
end

Certificates.register('rockenstein', Certificates::DNSRockenstein)
