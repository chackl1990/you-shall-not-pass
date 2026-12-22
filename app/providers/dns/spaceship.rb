# frozen_string_literal: true

class Certificates::Spaceship < Certificates::DNSProvider
  HOST = 'spaceship.dev'
  LABEL = 'Spaceship'
  FIELDS = %w[api_key api_secret zone].freeze

  def create_txt(name, value)
    record = { type: 'TXT', name: relative_name(name), value: value }
    request(Net::HTTP::Put, endpoint, body: { force: false, items: [record.merge(ttl: 600)] }, headers: auth)
    record
  end

  def delete_txt(record)
    request(Net::HTTP::Delete, endpoint, body: [record], headers: auth)
  end

  private

  def endpoint = "/api/v1/dns/records/#{zone}"

  def auth
    { 'X-API-Key' => @credentials.fetch('api_key'), 'X-API-Secret' => @credentials.fetch('api_secret') }
  end
end

Certificates.register('spaceship', Certificates::Spaceship)
