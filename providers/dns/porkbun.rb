# frozen_string_literal: true

class Certificates::Porkbun < Certificates::DNSProvider
  LABEL = 'Porkbun'
  FIELDS = %w[api_key secret_api_key zone].freeze
  HOST = 'api.porkbun.com'

  def create_txt(name, value)
    result = call("create/#{zone}", type: 'TXT', name: relative_name(name), content: value, ttl: '300')
    record_id(result.fetch('id'))
  end

  def delete_txt(id)
    call("delete/#{zone}/#{record_id(id)}")
  end

  private

  def call(operation, data = {})
    payload = data.merge(apikey: @credentials.fetch('api_key'), secretapikey: @credentials.fetch('secret_api_key'))
    result = request(Net::HTTP::Post, "/api/json/v3/dns/#{operation}", body: payload)
    raise Certificates::OrderError, 'Porkbun DNS request failed' unless result['status'] == 'SUCCESS'
    result
  end
end

Certificates.register('porkbun', Certificates::Porkbun)
