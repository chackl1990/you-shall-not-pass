# frozen_string_literal: true

class Certificates::DNSNsone < Certificates::NativeDNS
  LABEL = 'NS1'
  FIELDS = %w[zone api_key exclusive].freeze
  HOST = 'api.nsone.net'

  private

  def change(name, value, id)
    headers = {'X-NSONE-Key'=>c(:api_key)}
    path = "/v1/zones/#{zone}/#{name}/TXT"
    if id
      current = api(:get,path,nil,headers)
      check(current.fetch('answers').map { |a| a['answer'] } == [[value]])
      api(:delete,path,nil,headers)
    else
      api(:put,path,{zone: zone, domain: name, type: 'TXT', ttl: 60, answers: [{answer:[value]}]},headers)
    end
  end
end

Certificates.register('nsone', Certificates::DNSNsone)
