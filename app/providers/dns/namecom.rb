# frozen_string_literal: true

class Certificates::NameCom < Certificates::RecordProvider
  LABEL = 'Name.com (Core)'
  FIELDS = %w[username api_token zone].freeze
  HOST = 'api.name.com'
  ID_PATH = %w[id].freeze

  def collection = "/core/v1/domains/#{zone}/records"
  def attributes(name, value) = { host: name, type: 'TXT', answer: value, ttl: 300 }

  private

  def bearer
    credentials = @credentials.values_at('username', 'api_token').join(':')
    { 'Authorization' => "Basic #{Base64.strict_encode64(credentials)}" }
  end
end

Certificates.register('namecom', Certificates::NameCom)
