# frozen_string_literal: true

# v3 uses personal access tokens and returns one recordId per POST.
class Certificates::GoDaddy < Certificates::RecordProvider
  LABEL = 'GoDaddy (v3)'
  FIELDS = %w[api_token zone].freeze
  HOST = 'api.godaddy.com'
  ID_PATH = %w[recordId].freeze

  def collection = "/v3/domains/zones/#{zone}/dns-records"
  def attributes(name, value) = { name: name, type: 'TXT', data: value, ttl: 600 }
end

Certificates.register('godaddy', Certificates::GoDaddy)
