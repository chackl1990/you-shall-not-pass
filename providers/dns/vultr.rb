# frozen_string_literal: true

class Certificates::Vultr < Certificates::RecordProvider
  LABEL = 'Vultr'
  FIELDS = %w[api_token zone].freeze
  HOST = 'api.vultr.com'
  ID_PATH = %w[record id].freeze

  def collection = "/v2/domains/#{zone}/records"
  def attributes(name, value) = { type: 'TXT', name: name, data: value, ttl: 300 }
end

Certificates.register('vultr', Certificates::Vultr)
