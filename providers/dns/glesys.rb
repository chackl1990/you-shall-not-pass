# frozen_string_literal: true

class Certificates::GleSYS < Certificates::DNSProvider
  HOST = 'api.glesys.com'
  LABEL = 'GleSYS'
  FIELDS = %w[account api_key zone].freeze

  def create_txt(name, value)
    result = call('addrecord', domainname: zone, host: relative_name(name), data: value, type: 'TXT', ttl: 300)
    record_id(result.dig('record', 'recordid'))
  end

  def delete_txt(record)
    call('deleterecord', recordid: Integer(record_id(record), 10))
  end

  private

  def call(action, payload)
    credentials = @credentials.values_at('account', 'api_key').join(':')
    headers = { 'Authorization' => "Basic #{Base64.strict_encode64(credentials)}" }
    reply = request(Net::HTTP::Post, "/domain/#{action}", headers: headers, body: payload).fetch('response')
    raise Certificates::OrderError, 'GleSYS rejected the change' unless reply.dig('status', 'code') == 200
    reply
  end
end

Certificates.register('glesys', Certificates::GleSYS)
