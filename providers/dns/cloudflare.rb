# frozen_string_literal: true

class Certificates::Cloudflare < Certificates::DNSProvider
  LABEL = 'Cloudflare'
  FIELDS = %w[api_token zone_id].freeze
  HOST = 'api.cloudflare.com'

  def create_txt(name, value)
    result = call(Net::HTTP::Post, '', { type: 'TXT', name: name, content: value, ttl: 60 })
    record_id(result.fetch('id'))
  end

  def delete_txt(id)
    call(Net::HTTP::Delete, "/#{record_id(id)}")
  end

  private

  def call(method, suffix, data = nil)
    zone_id = record_id(@credentials.fetch('zone_id'))
    result = request(method, "/client/v4/zones/#{zone_id}/dns_records#{suffix}", body: data,
                     headers: { 'Authorization' => "Bearer #{@credentials.fetch('api_token')}" })
    raise Certificates::OrderError, 'Cloudflare rejected the DNS change' unless result['success']
    result.fetch('result')
  end
end

Certificates.register('cloudflare', Certificates::Cloudflare)
