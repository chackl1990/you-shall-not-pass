# frozen_string_literal: true

class Certificates::DNSLeaseweb < Certificates::NativeDNS
  LABEL = 'Leaseweb'
  FIELDS = %w[zone api_key exclusive].freeze
  HOST = 'api.leaseweb.com'

  private

  def change(name, value, id)
    headers = {'X-LSW-Auth'=>c(:api_key)}
    path = "/hosting/v2/domains/#{zone}/resourceRecordSets"
    row = {name: name+'.', type: 'TXT', ttl: 300, content: [value]}
    return api(:post,path,row,headers) unless id
    item = "#{path}/#{name}./TXT"
    check(api(:get,item,nil,headers)['content']==[value])
    api(:delete,item,nil,headers)
  end
end

Certificates.register('leaseweb', Certificates::DNSLeaseweb)
