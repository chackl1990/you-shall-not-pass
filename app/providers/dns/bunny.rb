# frozen_string_literal: true

class Certificates::Bunny < Certificates::DNSProvider
  LABEL = 'Bunny DNS'
  FIELDS = %w[api_key zone zone_id].freeze
  HOST = 'api.bunny.net'

  def create_txt(name, value)
    # Bunny uses PUT on the collection to add one new record. Type 3 means TXT.
    data = { Type: 3, Name: relative_name(name), Value: value, Ttl: 300 }
    result = request(Net::HTTP::Put, collection, body: data, headers: access)
    record_id(result.fetch('Id'))
  end

  def delete_txt(id)
    request(Net::HTTP::Delete, "#{collection}/#{record_id(id)}", headers: access)
  end

  private

  def collection = "/dnszone/#{record_id(@credentials.fetch('zone_id'))}/records"
  def access = { 'AccessKey' => @credentials.fetch('api_key') }
end

Certificates.register('bunny', Certificates::Bunny)
