# frozen_string_literal: true

class Certificates::DNSConstellix < Certificates::NativeDNS
  LABEL = 'Constellix DNS'
  FIELDS = %w[zone api_key secret_key domain_id].freeze
  HOST = 'api.dns.constellix.com'

  private

  def change(name, value, id)
    stamp = (Time.now.to_r * 1000).to_i.to_s
    mac = [OpenSSL::HMAC.digest('SHA1', c(:secret_key), stamp)].pack('m0')
    headers = {'x-cns-security-token'=>[c(:api_key), mac, stamp].join(':')}
    path = "/v1/domains/#{record_id(c(:domain_id))}/records/txt"
    return api(:delete, "#{path}/#{record_id(id)}", nil, headers) if id
    r = api(:post, path, {name: relative_name(name), ttl: 300, roundRobin: [{value: JSON.generate(value)}]}, headers)
    check(r.is_a?(Array) && r.one?)
    record_id(r.first['id'])
  end
end

Certificates.register('constellix', Certificates::DNSConstellix)
