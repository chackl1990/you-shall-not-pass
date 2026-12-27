# frozen_string_literal: true

class Certificates::DNSHover < Certificates::NativeDNS
  LABEL = 'Hover'
  FIELDS = %w[zone username password].freeze
  HOST = 'www.hover.com'

  private

  def change(name, value, id)
    session(:get,'/signin')
    auth = JSON.parse(session(:post,'/signin/auth.json',{username: c(:username),password: c(:password)}))
    check(auth['succeeded'] == true)
    path = "/api/domains/#{zone}/dns"
    if id
      item = unique(JSON.parse(session(:get,path)).fetch('domains')) { |d| d['domain_name'] == zone }
      row = unique(item.fetch('entries')) { |r| r.values_at('name','type','content') == [relative_name(name),'TXT',value] }
      reply = session(:delete,"/api/dns/#{record_id(row['id'])}")
    else
      reply = session(:post,path,{name: relative_name(name),type: 'TXT',ttl: 900,content: value})
    end
    check(JSON.parse(reply)['succeeded'] == true)
  end
end

Certificates.register('hover', Certificates::DNSHover)
