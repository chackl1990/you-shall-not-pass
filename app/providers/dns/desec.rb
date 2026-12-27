# frozen_string_literal: true

class Certificates::DNSDesec < Certificates::NativeDNS
  LABEL = 'deSEC'
  FIELDS = %w[zone api_token exclusive].freeze
  HOST = 'desec.io'

  private

  def change(name, value, id)
    headers = {'Authorization'=>"Token #{c(:api_token)}"}
    path = "/api/v1/domains/#{zone}/rrsets/"
    row = {subname: relative_name(name), type: 'TXT', ttl: 3600, records: [JSON.generate(value)]}
    return api(:post,path,row,headers) unless id
    item = "#{path}#{row[:subname]}/TXT/"
    check(api(:get,item,nil,headers)['records']==row[:records])
    api(:delete,item,nil,headers)
  end
end

Certificates.register('desec', Certificates::DNSDesec)
