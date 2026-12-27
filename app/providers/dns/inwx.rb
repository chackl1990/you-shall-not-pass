# frozen_string_literal: true

class Certificates::DNSInwx < Certificates::NativeDNS
  LABEL = 'INWX'
  FIELDS = %w[zone username password].freeze
  HOST = 'api.domrobot.com'

  private

  def change(name, value, id)
    rpc('account.login',{user: c(:username),pass: c(:password),lang: 'en'})
    return rpc('nameserver.deleteRecord',{id: record_id(id)}) if id
    record_id(rpc('nameserver.createRecord',{domain: zone,name: name,type: 'TXT',content: value,ttl: 300}).dig('resData','id'))
  end

  def rpc(method,params)
    data = JSON.parse(session(:post,'/jsonrpc/',json: {method: method,params: params}))
    check(data['code'] == 1000 && !data.dig('resData','tfa'))
    data
  end
end

Certificates.register('inwx', Certificates::DNSInwx)
