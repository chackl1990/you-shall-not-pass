# frozen_string_literal: true

class Certificates::Infomaniak < Certificates::RecordProvider
  LABEL = 'Infomaniak'
  FIELDS = %w[api_token zone].freeze
  HOST = 'api.infomaniak.com'
  ID_PATH = %w[data id].freeze

  def collection = "/2/zones/#{zone}/records"
  def attributes(name, value) = { source: name, type: 'TXT', target: value, ttl: 300 }
end

Certificates.register('infomaniak', Certificates::Infomaniak)
