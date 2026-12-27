# frozen_string_literal: true

class Certificates::DNSCloudxns < Certificates::PanelDNS
  LABEL = 'CloudXNS (legacy opt-in)'
  FIELDS = %w[zone api_key secret domain_id].freeze
  SLUG = 'cloudxns'

  private

  def change(name, value, id)
    check(@endpoint == 'www.cloudxns.net')
    domain = record_id(c(:domain_id))
    host = relative_name(name)
    unless id
      xns(:post,'/record',{domain_id: domain,host: host,value: value,type: 'TXT',line_id: 1})
      return true
    end
    row = unique(xns(:get,"/record/#{domain}?host_id=0&offset=0&row_num=2000").fetch('data')) do |r|
      r.values_at('host','type','value') == [host,'TXT',value]
    end
    xns(:delete,"/record/#{record_id(row['record_id'])}/#{domain}")
  end

  def xns(method,path,data=nil)
    path = '/api2'+path
    stamp = Time.now.utc.strftime('%a %b %d %H:%M:%S %Y')
    body = data && JSON.generate(data)
    digest = OpenSSL::Digest::MD5.hexdigest(c(:api_key)+"https://#{@endpoint}"+path+body.to_s+stamp+c(:secret))
    result = api(method,path,nil,{'API-KEY'=>c(:api_key),'API-REQUEST-DATE'=>stamp,'API-HMAC'=>digest,'API-FORMAT'=>'json'},wire: body)
    check(result['code'].to_s == '1')
    result
  end
end

Certificates.register('cloudxns', Certificates::DNSCloudxns)
