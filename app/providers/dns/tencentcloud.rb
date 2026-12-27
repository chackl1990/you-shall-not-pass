# frozen_string_literal: true

class Certificates::DNSTencentcloud < Certificates::TencentDNS
  LABEL = 'Tencent Cloud DNSPod'
  FIELDS = %w[zone secret_id secret_key].freeze
  HOST = 'dnspod.tencentcloudapi.com'

  private

  def change(name, value, id)
    return rpc('DeleteRecord', Domain: zone, RecordId: Integer(id)) if id
    record_id(rpc('CreateRecord', Domain: zone, SubDomain: relative_name(name), RecordType: 'TXT',
                  RecordLine: '默认', Value: value, TTL: 600)['RecordId'])
  end
end

Certificates.register('tencentcloud', Certificates::DNSTencentcloud)
