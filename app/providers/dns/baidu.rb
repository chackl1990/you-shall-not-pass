# frozen_string_literal: true

class Certificates::DNSBaidu < Certificates::NativeDNS
  LABEL = 'Baidu Cloud DNS'
  FIELDS = %w[zone access_key secret_key].freeze
  HOST = 'dns.baidubce.com'

  private

  def change(name, value, id)
    path = "/v1/dns/zone/#{zone}/record"
    rr = relative_name(name)
    unless id
      bce(:post,path,JSON.generate(rr: rr,type: 'TXT',value: value,ttl: 300,line: 'default'))
      return true
    end
    matches = bce(:get,path).fetch('records').select { |r| r.values_at('rr','type','value') == [rr,'TXT',value] }
    check(matches.one?)
    bce(:delete,path+'/'+record_id(matches.first['id']))
  end

  def bce(verb,path,body=nil)
    stamp = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%SZ')
    prefix = "bce-auth-v1/#{c(:access_key)}/#{stamp}/1800"
    key = OpenSSL::HMAC.hexdigest('SHA256',c(:secret_key),prefix)
    headers = {'content-type'=>'application/json','host'=>HOST,'x-bce-content-sha256'=>OpenSSL::Digest::SHA256.hexdigest(body.to_s),'x-bce-date'=>stamp}
    canonical = headers.map { |k,v| k+':'+URI.encode_www_form_component(v) }.join("\n")
    sig = OpenSSL::HMAC.hexdigest('SHA256',key,[verb.to_s.upcase,path,'',canonical].join("\n"))
    headers['Authorization'] = prefix+'/'+headers.keys.join(';')+'/'+sig
    response = api(verb,path,nil,headers,wire: body)
    check(!response['code'])
    response
  end
end

Certificates.register('baidu', Certificates::DNSBaidu)
