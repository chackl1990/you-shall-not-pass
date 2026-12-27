# frozen_string_literal: true

class Certificates::DNSLoopia < Certificates::NativeDNS
  LABEL = 'Loopia'
  FIELDS = %w[zone username password].freeze
  HOST = 'api.loopia.se'

  private

  def change(name, value, id)
    if id
      rows = rpc('getZoneRecords',name).xpath('.//struct').map do |r|
        r.xpath('member').to_h { |m| [m.at_xpath('name').text,m.at_xpath('value').text.strip] }
      end
      row = unique(rows) { |r| r.values_at('type','rdata') == ['TXT',value] }
      response = rpc('removeZoneRecord',name,"<int>#{Integer(row.fetch('record_id'))}</int>")
    else
      fields = {type: 'TXT',ttl: 300,priority: 0,rdata: value,record_id: 0}.map do |key,val|
        tag = val.is_a?(Integer) ? 'int' : 'string'
        "<member><name>#{key}</name><value><#{tag}>#{val}</#{tag}></value></member>"
      end
      response = rpc('addZoneRecord',name,"<struct>#{fields.join}</struct>")
    end
    check(response.text.strip == 'OK')
  end

  def rpc(method,name,extra=nil)
    args = [c(:username),c(:password),zone,relative_name(name)].map { |arg| "<string>#{escape(arg)}</string>" }
    args << extra if extra
    params = args.map { |arg| "<param><value>#{arg}</value></param>" }.join
    body = "<methodCall><methodName>#{method}</methodName><params>#{params}</params></methodCall>"
    xml(api(:post,'/RPCSERV',nil,{},wire: body,media: 'text/xml',raw: true)).at_xpath('params/param/value') || check(false)
  end
end

Certificates.register('loopia', Certificates::DNSLoopia)
