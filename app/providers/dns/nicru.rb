# frozen_string_literal: true

class Certificates::DNSNicru < Certificates::NativeDNS
  LABEL = 'RU-CENTER'
  FIELDS = %w[zone client_id client_secret username password scope service].freeze
  HOST = 'api.nic.ru'

  private

  def change(name, value, id)
    form = {grant_type: 'password',username: c(:username),password: c(:password),scope: c(:scope)}
    token = api(:post,'/oauth/token',nil,basic(c(:client_id),c(:client_secret)),form: form).fetch('access_token')
    @auth = {'Authorization'=>"Bearer #{token}"}
    base = "/dns-master/services/#{record_id(c(:service))}/zones/#{zone}"
    path = base+'/records'
    rel = relative_name(name)
    if id
      row = unique(nic(:get,path).xpath('.//rr')) do |rr|
        rr.at_xpath('name')&.text == rel && rr.at_xpath('type')&.text == 'TXT' && rr.xpath('txt/string').map(&:text) == [value]
      end
      nic(:delete,path+'/'+record_id(row['id']))
    else
      nic(:put,path,"<request><rr-list><rr><name>#{rel}</name><ttl>300</ttl><type>TXT</type><txt><string>#{value}</string></txt></rr></rr-list></request>")
    end
    nic(:post,base+'/commit')
  end

  def nic(verb,path,body=nil)
    doc = xml(api(verb,path,nil,@auth,wire: body,media: 'application/xml',raw: true))
    check(doc.at_xpath('status')&.text == 'success')
    doc
  end
end

Certificates.register('nicru', Certificates::DNSNicru)
