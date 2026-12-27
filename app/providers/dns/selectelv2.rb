# frozen_string_literal: true

class Certificates::DNSSelectelv2 < Certificates::NativeDNS
  LABEL = 'Selectel v2'
  FIELDS = %w[zone username password account_id project_name zone_id exclusive].freeze
  HOST = 'api.selectel.ru'

  private

  def change(name, value, id)
    domain = {name: c(:account_id)}
    user = {name: c(:username), password: c(:password), domain: domain}
    auth = {identity: {methods: ['password'],password: {user: user}},scope: {project: {name: c(:project_name),domain: domain}}}
    response = {}
    api(:post,'/identity/v3/auth/tokens',{auth: auth},{},endpoint: 'cloud.api.selcloud.ru',response_headers:response)
    headers = {'X-Auth-Token'=>response.fetch('x-subject-token').first}
    path = "/domains/v2/zones/#{record_id(c(:zone_id))}/rrset"
    data = {name: name+'.', ttl: 300, type: 'TXT', records: [{content: JSON.generate(value),disabled: false}]}
    return record_id(api(:post,path,data,headers)['id']) unless id
    item = path+'/'+record_id(id)
    check(api(:get,item,nil,headers).fetch('records').map { |r| r['content'] }==[JSON.generate(value)])
    api(:delete,item,nil,headers)
  end
end

Certificates.register('selectelv2', Certificates::DNSSelectelv2)
