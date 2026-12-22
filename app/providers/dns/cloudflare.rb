# frozen_string_literal: true

class Certificates::Cloudflare < Certificates::DNSProvider
  LABEL = 'Cloudflare'
  FIELDS = %w[api_token zone_id].freeze
  HOST = 'api.cloudflare.com'

  def initialize(credentials)
    if credentials.is_a?(Hash) && credentials['zone_id'].to_s.strip.empty?
      credentials = credentials.merge('zone_id'=>'auto')
    end
    super(credentials)
  end

  def create_txt(name, value)
    zone = automatic? ? find_zone(name) : record_id(@credentials.fetch('zone_id'))
    path = "/client/v4/zones/#{zone}/dns_records"
    result = call(Net::HTTP::Post, path, { type: 'TXT', name: name, content: value, ttl: 60 })
    id = record_id(result.fetch('id'))
    automatic? ? [zone, id] : id
  end

  def delete_txt(token)
    if automatic?
      raise Certificates::OrderError, 'Invalid DNS receipt' unless token.is_a?(Array) && token.size == 2
      zone, id = token.map { |item| record_id(item) }
    else
      zone, id = record_id(@credentials.fetch('zone_id')), record_id(token)
    end
    call(Net::HTTP::Delete, "/client/v4/zones/#{zone}/dns_records/#{id}")
  end

  private

  def automatic? = @credentials['zone_id'].casecmp?('auto')

  def find_zone(name)
    labels = name.downcase.delete_prefix('_acme-challenge.').delete_suffix('.').split('.')
    while labels.size >= 2
      candidate = labels.join('.')
      raise Certificates::OrderError, 'Invalid zone' unless Certificates::NAME.match?(candidate)
      response = call(Net::HTTP::Get, "/client/v4/zones?name=#{candidate}&status=active")
      unless response.is_a?(Array) && response.length <= 1
        raise Certificates::OrderError, 'Ambiguous Cloudflare zone. Enter the zone ID.'
      end
      if (row = response.first)
        unless row['name'] == candidate && row['status']=='active'
          raise Certificates::OrderError, 'Unexpected Cloudflare zone'
        end
        return record_id(row.fetch('id'))
      end
      labels.shift
    end
    raise Certificates::OrderError, 'Cloudflare zone not found. Check permissions or specify the zone ID.'
  end

  def call(method, path, data = nil)
    result = request(method, path, body: data, headers: bearer)
    raise Certificates::OrderError, 'Cloudflare rejected the DNS change' unless result['success']
    result.fetch('result')
  end
end

Certificates.register('cloudflare', Certificates::Cloudflare)
