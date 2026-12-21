# frozen_string_literal: true

class Certificates::Simply < Certificates::DNSProvider
  HOST = 'api.simply.com'
  LABEL = 'Simply.com (v3)'
  FIELDS = %w[api_token zone].freeze

  def create_txt(name, value)
    record = { type: 'TXT', name: relative_name(name), data: value, ttl: 300 }
    result = request(Net::HTTP::Post, collection, headers: bearer, body: record)
    record_id(result.dig('record', 'id'))
  end

  def delete_txt(id)
    request(Net::HTTP::Delete, "#{collection}#{record_id(id)}/", headers: bearer)
  end

  private

  def collection = "/3/products/#{zone}/dns/records/"
end

Certificates.register('simply', Certificates::Simply)
