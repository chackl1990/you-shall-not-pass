# frozen_string_literal: true

class Certificates::DNSAliyun < Certificates::NativeDNS
  LABEL = 'Alibaba Cloud DNS'
  FIELDS = %w[zone access_key_id secret_key].freeze
  HOST = 'alidns.aliyuncs.com'

  private

  def change(name, value, id)
    params = {'Format'=>'JSON', 'Version'=>'2015-01-09', 'AccessKeyId'=>c(:access_key_id),
              'Timestamp'=>Time.now.utc.iso8601, 'SignatureMethod'=>'HMAC-SHA1', 'SignatureVersion'=>'1.0',
              'SignatureNonce'=>SecureRandom.uuid}
    params.merge!(id ? {'Action'=>'DeleteDomainRecord', 'RecordId'=>id} :
                  {'Action'=>'AddDomainRecord', 'DomainName'=>zone, 'RR'=>relative_name(name), 'Type'=>'TXT', 'Value'=>value})
    escape = ->(v) { URI.encode_www_form_component(v).gsub('+','%20').gsub('%7E','~').gsub('*','%2A') }
    canonical = params.sort.map { |k,v| "#{escape.call(k)}=#{escape.call(v)}" }.join('&')
    signature = OpenSSL::HMAC.digest('SHA1', c(:secret_key)+'&', 'POST&%2F&'+escape.call(canonical))
    r = api(:post, '/', nil, {}, form: params.merge('Signature'=>[signature].pack('m0')))
    check(!r['Code'] && r['RequestId'])
    record_id(r['RecordId']) unless id
  end
end

Certificates.register('aliyun', Certificates::DNSAliyun)
