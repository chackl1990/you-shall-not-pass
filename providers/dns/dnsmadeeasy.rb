# frozen_string_literal: true

require 'time'

class Certificates::DNSMadeEasy < Certificates::DNSProvider
  LABEL = 'DNS Made Easy'
  FIELDS = %w[api_key api_secret zone domain_id].freeze
  HOST = 'api.dnsmadeeasy.com'

  def create_txt(name, value)
    data = { type: 'TXT', name: relative_name(name), value: value, gtdLocation: 'DEFAULT', ttl: 300 }
    result = request(Net::HTTP::Post, collection, headers: auth, body: data)
    id(result.fetch('id'))
  end

  def delete_txt(record)
    # DELETE of the collection would remove *all* records. Only permit a
    # positive numeric ID returned by the single-record creation endpoint.
    request(Net::HTTP::Delete, "#{collection}#{id(record)}", headers: auth)
  end

  private

  def id(value)
    raise Certificates::OrderError, 'Invalid DNS Made Easy identifier' unless /\A[1-9][0-9]*\z/.match?(value.to_s)
    value.to_s
  end

  def collection = "/V2.0/dns/managed/#{id(@credentials.fetch('domain_id'))}/records/"

  def auth
    date = Time.now.httpdate
    { 'x-dnsme-apiKey' => @credentials.fetch('api_key'), 'x-dnsme-requestDate' => date,
      'x-dnsme-hmac' => OpenSSL::HMAC.hexdigest('SHA1', @credentials.fetch('api_secret'), date) }
  end
end

Certificates.register('dnsmadeeasy', Certificates::DNSMadeEasy)
