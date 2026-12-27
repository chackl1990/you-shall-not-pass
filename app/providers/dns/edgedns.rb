# frozen_string_literal: true

class Certificates::DNSEdgedns < Certificates::PanelDNS
  LABEL = 'Akamai Edge DNS'
  FIELDS = %w[zone client_token access_token client_secret exclusive].freeze
  SLUG = 'edgedns'

  private

  def change(name, value, id)
    check(@endpoint.end_with?('.akamaiapis.net'))
    path = "/config-dns/v2/zones/#{zone}/names/#{name}/types/TXT"
    if id
      current = edge(:get,path)
      check([[value],[JSON.generate(value)]].include?(current['rdata']))
      edge(:delete,path)
    else
      edge(:post,path,JSON.generate(name: name,type: 'TXT',ttl: 600,rdata: [JSON.generate(value)]))
    end
  end

  def edge(verb,path,body=nil)
    stamp = Time.now.utc.strftime('%Y%m%dT%H:%M:%S+0000')
    prefix = "EG1-HMAC-SHA256 client_token=#{c(:client_token)};access_token=#{c(:access_token)};timestamp=#{stamp};nonce=#{SecureRandom.uuid};"
    digest = body ? [OpenSSL::Digest::SHA256.digest(body)].pack('m0') : ''
    data = [verb.to_s.upcase,'https',@endpoint,path,'',digest,prefix].join("\t")
    key = [OpenSSL::HMAC.digest('SHA256',c(:client_secret),stamp)].pack('m0')
    signature = [OpenSSL::HMAC.digest('SHA256',key,data)].pack('m0')
    api(verb,path,nil,{'Authorization'=>prefix+'signature='+signature},wire: body)
  end
end

Certificates.register('edgedns', Certificates::DNSEdgedns)
