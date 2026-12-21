# frozen_string_literal: true

class Certificates::OVH < Certificates::DNSProvider
  HOST = 'api.eu.ovhcloud.com'
  LABEL = 'OVHcloud (EU)'
  FIELDS = %w[application_key application_secret consumer_key zone].freeze

  def create_txt(name, value)
    data = { fieldType: 'TXT', subDomain: relative_name(name), target: value, ttl: 300 }
    id = record_id(call(Net::HTTP::Post, '/record', data).fetch('id'))
    begin
      call(Net::HTTP::Post, '/refresh')
    rescue StandardError
      # The record can already exist even if publication failed.
      delete_txt(id)
      raise
    end
    id
  end

  def delete_txt(id)
    call(Net::HTTP::Delete, "/record/#{record_id(id)}")
    call(Net::HTTP::Post, '/refresh')
  end

  private

  def call(method, suffix, payload = nil)
    # Sign the exact JSON serialization used by DNSProvider#request.
    path = "/1.0/domain/zone/#{zone}#{suffix}"
    now = Time.now.to_i.to_s
    ck = @credentials.fetch('consumer_key')
    message = [@credentials.fetch('application_secret'), ck, method::METHOD,
               "https://#{HOST}#{path}", payload ? JSON.generate(payload) : '', now].join('+')
    headers = {
      'X-Ovh-Application' => @credentials.fetch('application_key'), 'X-Ovh-Consumer' => ck,
      'X-Ovh-Timestamp' => now, 'X-Ovh-Signature' => '$1$' + OpenSSL::Digest::SHA1.hexdigest(message)
    }
    request(method, path, headers: headers, body: payload)
  end
end

Certificates.register('ovh', Certificates::OVH)
