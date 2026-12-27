# frozen_string_literal: true

class Certificates::DNSRoute53 < Certificates::NativeDNS
  LABEL = 'AWS Route 53'
  FIELDS = %w[zone access_key_id secret_access_key zone_id exclusive].freeze
  HOST = 'route53.amazonaws.com'

  private

  def change(name, value, id)
    path = "/2013-04-01/hostedzone/#{record_id(c(:zone_id))}/rrset"
    body = <<~XML
      <ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
      <ChangeBatch><Changes><Change><Action>#{id ? 'DELETE' : 'CREATE'}</Action>
      <ResourceRecordSet><Name>#{name}.</Name><Type>TXT</Type><TTL>60</TTL>
      <ResourceRecords><ResourceRecord><Value>"#{value}"</Value></ResourceRecord></ResourceRecords>
      </ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>
    XML
    stamp = Time.now.utc.strftime('%Y%m%dT%H%M%SZ')
    parts = [stamp[0,8], 'us-east-1', 'route53', 'aws4_request']
    scope = parts.join('/')
    hash = OpenSSL::Digest::SHA256
    signed = 'host;x-amz-date'
    canonical = ["POST",path,"","host:#{HOST}\nx-amz-date:#{stamp}\n",signed,hash.hexdigest(body)].join("\n")
    key = parts.reduce('AWS4'+c(:secret_access_key)) { |k,s| OpenSSL::HMAC.digest('SHA256', k, s) }
    signature = OpenSSL::HMAC.hexdigest('SHA256',key,["AWS4-HMAC-SHA256",stamp,scope,hash.hexdigest(canonical)].join("\n"))
    auth = "AWS4-HMAC-SHA256 Credential=#{c(:access_key_id)}/#{scope}, SignedHeaders=#{signed}, Signature=#{signature}"
    reply = api(:post,path,nil,{'Authorization'=>auth,'X-Amz-Date'=>stamp},wire: body,media: 'application/xml',raw: true)
    check(xml(reply).name == 'ChangeResourceRecordSetsResponse')
  end
end

Certificates.register('route53', Certificates::DNSRoute53)
