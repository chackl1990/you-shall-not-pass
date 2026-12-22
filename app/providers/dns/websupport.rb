# frozen_string_literal: true

class Certificates::Websupport < Certificates::DNSProvider
  HOST = 'rest.websupport.sk'
  LABEL = 'Websupport (v2)'
  FIELDS = %w[api_key api_secret service_id zone].freeze

  def create_txt(name, value)
    record = { 'type' => 'TXT', 'name' => relative_name(name), 'content' => value }
    call(Net::HTTP::Post, collection, body: record.merge('ttl' => 600))
    record
  end

  def delete_txt(record)
    # POST returns 204. Resolve the identifier using the challenge value and
    # require one unambiguous exact match before sending the single-ID DELETE.
    query = URI.encode_www_form('filters[content]' => record.fetch('content'))
    result = call(Net::HTTP::Get, collection, query: "?#{query}")
    entries = result.fetch('data')
    matches = entries.select { |entry| entry.slice('type', 'name', 'content') == record }
    unless entries.size == result.fetch('totalRecords') && matches.one?
      raise Certificates::OrderError, 'Websupport cleanup requires one matching TXT record'
    end
    id = record_id(matches.first.fetch('id'))
    call(Net::HTTP::Delete, "#{collection}/#{id}")
  end

  private

  def collection = "/v2/service/#{record_id(@credentials.fetch('service_id'))}/dns/record"

  def call(method, path, body: nil, query: '')
    now = Time.now.utc
    message = [method::METHOD, path, now.to_i].join(' ')
    signature = OpenSSL::HMAC.hexdigest('SHA1', @credentials.fetch('api_secret'), message)
    token = Base64.strict_encode64([@credentials.fetch('api_key'), signature].join(':'))
    auth = { 'X-Date' => now.strftime('%Y%m%dT%H%M%SZ'), 'Authorization' => "Basic #{token}" }
    request(method, path + query, body: body, headers: auth)
  end
end

Certificates.register('websupport', Certificates::Websupport)
