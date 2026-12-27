# frozen_string_literal: true

class Certificates::DNSGcore < Certificates::NativeDNS
  LABEL = 'Gcore DNS'
  FIELDS = %w[zone api_key exclusive].freeze
  HOST = 'api.gcore.com'

  private

  def change(name, value, id)
    headers = {'Authorization'=>"APIKey #{c(:api_key)}"}
    path = "/dns/v2/zones/#{zone}/#{name}/TXT"
    current = api(:get,path,nil,headers,missing: true)
    if id
      check(current && current.fetch('resource_records').map { |r| r['content'] } == [[value]])
      api(:delete,path,nil,headers)
    else
      check(current.nil?)
      api(:put,path,{ttl: 120, resource_records: [{content:[value], enabled:true}]},headers)
    end
  end
end

Certificates.register('gcore', Certificates::DNSGcore)
