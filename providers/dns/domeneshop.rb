# frozen_string_literal: true

class Certificates::Domeneshop < Certificates::RecordProvider
  LABEL = 'Domeneshop'
  FIELDS = %w[api_token api_secret zone domain_id].freeze
  HOST = 'api.domeneshop.no'
  ID_PATH = %w[id].freeze

  def collection = "/v0/domains/#{record_id(@credentials.fetch('domain_id'))}/dns"
  def attributes(name, value) = { host: name, type: 'TXT', data: value, ttl: 60 }

  private

  def bearer
    credentials = @credentials.values_at('api_token', 'api_secret').join(':')
    { 'Authorization' => "Basic #{Base64.strict_encode64(credentials)}" }
  end
end

Certificates.register('domeneshop', Certificates::Domeneshop)
