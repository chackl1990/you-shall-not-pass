# frozen_string_literal: true

class Certificates::DNSHosterby < Certificates::NativeDNS
  LABEL = 'hoster.by'
  FIELDS = %w[zone access_key secret_key order_id exclusive].freeze
  HOST = 'serviceapi.hoster.by'

  private

  def change(name, value, id)
    auth = api(:post,'/service/account/create/token',nil,{'Access-Key'=>c(:access_key),'Secret-Key'=>c(:secret_key)})
    headers = {'Access-Token'=>auth.fetch('payload').fetch('accessToken')}
    path = "/dns/orders/#{record_id(c(:order_id))}/records/txt"
    data = {name: name+'.', ttl: 600, records: [{content: JSON.generate(value), disabled: false}]}
    if id
      rows = api(:get,path,nil,headers).fetch('payload').fetch('records').select { |row| row['name'].delete_suffix('.')==name }
      check(rows.one? && rows.first.fetch('records').map { |r| r['content'] }==[JSON.generate(value)])
      r = api(:delete,path+'/'+name+'.',nil,headers)
    else
      r = api(:post,path,data,headers)
    end
    check(r['statusCode'].to_s.downcase!='error')
  end
end

Certificates.register('hosterby', Certificates::DNSHosterby)
