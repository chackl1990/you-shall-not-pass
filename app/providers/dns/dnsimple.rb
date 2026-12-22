# frozen_string_literal: true

class Certificates::DNSimple < Certificates::RecordProvider
  LABEL = 'DNSimple'
  FIELDS = %w[api_token account_id zone].freeze
  HOST = 'api.dnsimple.com'
  ID_PATH = %w[data id].freeze

  def collection = "/v2/#{record_id(@credentials.fetch('account_id'))}/zones/#{zone}/records"
  def attributes(name, value) = { type: 'TXT', name: name, content: value, ttl: 60 }
end

Certificates.register('dnsimple', Certificates::DNSimple)
