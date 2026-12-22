# frozen_string_literal: true

class Certificates::DigitalOcean < Certificates::RecordProvider
  LABEL = 'DigitalOcean'
  FIELDS = %w[api_token zone].freeze
  HOST = 'api.digitalocean.com'
  ID_PATH = %w[domain_record id].freeze

  def collection = "/v2/domains/#{zone}/records"
  def attributes(name, value) = { type: 'TXT', name: name, data: value, ttl: 60 }
end

Certificates.register('digitalocean', Certificates::DigitalOcean)
