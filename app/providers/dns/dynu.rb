# frozen_string_literal: true

class Certificates::Dynu < Certificates::RecordProvider
  HOST = 'api.dynu.com'
  LABEL = 'Dynu'
  FIELDS = %w[api_key zone domain_id].freeze
  ID_PATH = %w[id].freeze

  def collection = "/v2/dns/#{domain_id}/record"

  def attributes(name, value)
    { domainId: domain_id, nodeName: name, textData: value, recordType: 'TXT', state: true }
  end

  private

  def domain_id = Integer(@credentials.fetch('domain_id'), 10)
  def bearer = { 'API-Key' => @credentials.fetch('api_key') }
end

Certificates.register('dynu', Certificates::Dynu)
