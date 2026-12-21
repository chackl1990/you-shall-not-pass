# frozen_string_literal: true

class Certificates::LuaDNS < Certificates::RecordProvider
  LABEL = 'LuaDNS'
  FIELDS = %w[email api_key zone zone_id].freeze
  HOST = 'api.luadns.com'
  ID_PATH = %w[id].freeze

  def collection = "/v1/zones/#{record_id(@credentials.fetch('zone_id'))}/records"
  def attributes(name, value) = { name: "#{name}.#{zone}.", type: 'TXT', content: value, ttl: 300 }

  private

  def bearer
    credentials = @credentials.values_at('email', 'api_key').join(':')
    { 'Authorization' => "Basic #{Base64.strict_encode64(credentials)}" }
  end
end

Certificates.register('luadns', Certificates::LuaDNS)
