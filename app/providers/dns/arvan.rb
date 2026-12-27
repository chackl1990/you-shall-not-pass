# frozen_string_literal: true

class Certificates::Arvan < Certificates::DNSProvider
  LABEL = 'ArvanCloud'
  FIELDS = %w[api_key zone].freeze
  HOST = 'napi.arvancloud.ir'

  def create_txt(name, value)
    host = relative_name(name)
    result = request(Net::HTTP::Post, collection, body: {'type'=>'txt', 'name'=>host, 'value'=>{'text'=>value}, 'ttl'=>300}, headers: auth)
    record_id(result.dig('data','id'))
  end

  def delete_txt(id)
    request(Net::HTTP::Delete, "#{collection}/#{record_id(id)}", headers: auth)
  end

  private

  def collection = "/cdn/4.0/domains/#{zone}/dns-records"

  def auth
    { 'Authorization'=>"Apikey #{@credentials.fetch('api_key').sub(/\AApikey\s+/i, '')}" }
  end
end

Certificates.register('arvan', Certificates::Arvan)
