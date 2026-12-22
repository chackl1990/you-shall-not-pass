# frozen_string_literal: true

class Certificates::IONOS < Certificates::DNSProvider
  LABEL = 'IONOS Hosting'
  FIELDS = %w[api_key zone zone_id].freeze
  HOST = 'api.hosting.ionos.com'

  def create_txt(name, value)
    relative_name(name)
    # Do not let a conflicting service record get deactivated by a TXT change.
    current = request(Net::HTTP::Get, "#{endpoint}?recordName=#{URI.encode_www_form_component(name)}", headers: access)
    unless current.fetch('name').downcase == zone && current.fetch('records').all? { |r| r['type'] == 'TXT' }
      raise Certificates::OrderError, 'IONOS zone mismatch or conflicting record'
    end
    data = { name: name, type: 'TXT', content: value, ttl: 300, prio: 0, disabled: false }
    result = request(Net::HTTP::Post, "#{endpoint}/records", body: [data], headers: access)
    unless result.is_a?(Array) && result.size == 1 && result.first.is_a?(Hash) && result.first['name'] == name && result.first['type'] == 'TXT'
      raise Certificates::OrderError, 'Unexpected IONOS record response'
    end
    record_id(result.first.fetch('id'))
  end

  def delete_txt(id)
    request(Net::HTTP::Delete, "#{endpoint}/records/#{record_id(id)}", headers: access)
  end

  private

  def access = { 'X-API-Key' => @credentials.fetch('api_key') }
  def endpoint = "/dns/v1/zones/#{record_id(@credentials.fetch('zone_id'))}"
end

Certificates.register('ionos', Certificates::IONOS)
