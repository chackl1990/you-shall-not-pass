# frozen_string_literal: true

class Certificates::Linode < Certificates::RecordProvider
  LABEL = 'Linode'
  FIELDS = %w[api_token zone domain_id].freeze
  HOST = 'api.linode.com'
  ID_PATH = %w[id].freeze

  def collection = "/v4/domains/#{record_id(@credentials.fetch('domain_id'))}/records"
  def attributes(name, value) = { type: 'TXT', name: name, target: value, ttl_sec: 300 }
end

Certificates.register('linode', Certificates::Linode)
