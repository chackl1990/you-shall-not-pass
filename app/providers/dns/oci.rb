# frozen_string_literal: true

class Certificates::DNSOci < Certificates::NativeDNS
  LABEL = 'Oracle Cloud DNS'
  FIELDS = %w[zone region zone_id tenancy user_id fingerprint private_key_base64].freeze
  HOST = 'oraclecloud.com'

  private

  def change(name, value, id)
    require 'time'
    check(/\A[a-z]+-[a-z]+-\d+\z/.match?(c(:region)))
    host = "dns.#{c(:region)}.#{HOST}"
    zone_id = c(:zone_id)
    check(/\A[A-Za-z0-9._-]+\z/.match?(zone_id) && !zone_id.start_with?("."))
    path = "/20180115/zones/#{zone_id}/records"
    body = JSON.generate(items: [{operation: id ? 'REMOVE' : 'ADD', domain: name, rtype: 'TXT', ttl: 60, rdata: JSON.generate(value)}])
    key_id = %i[tenancy user_id fingerprint].map { |field| c(field) }.join('/')
    date = Time.now.httpdate
    digest = [OpenSSL::Digest::SHA256.digest(body)].pack('m0')
    data = "(request-target): patch #{path}\nhost: #{host}\ndate: #{date}\ncontent-type: application/json\ncontent-length: #{body.bytesize}\nx-content-sha256: #{digest}"
    key = OpenSSL::PKey::RSA.new(c(:private_key_base64).unpack1('m0'))
    sig = [key.sign('SHA256',data)].pack('m0')
    auth = %(Signature version="1",keyId="#{key_id}",algorithm="rsa-sha256",headers="(request-target) host date content-type content-length x-content-sha256",signature="#{sig}")
    api(:patch,path,nil,{'Authorization'=>auth,'Date'=>date,'X-Content-SHA256'=>digest},endpoint: host,wire: body)
  end
end

Certificates.register('oci', Certificates::DNSOci)
