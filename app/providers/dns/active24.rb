# frozen_string_literal: true

class Certificates::DNSActive24 < Certificates::NativeDNS
  LABEL = 'Active24'
  FIELDS = %w[zone api_key api_secret service_id].freeze
  HOST = 'rest.active24.cz'

  private

  def change(name, value, id)
    path = "/v2/service/#{record_id(c(:service_id))}/dns/record"
    record = {'type'=>'TXT', 'name'=>relative_name(name), 'content'=>value}
    return send_signed(:post, path, record.merge('ttl'=>300)) unless id
    rows = send_signed(:get, path, nil, '?'+URI.encode_www_form('filters[content]'=>value))
    matches = rows.fetch('data').select { |row| row.slice(*record.keys)==record }
    check(matches.one? && rows['totalRecords']==rows['data'].size)
    send_signed(:delete, "#{path}/#{record_id(matches.first['id'])}")
  end

  def send_signed(verb, path, body=nil, query='')
    now = Time.now.utc
    digest = OpenSSL::HMAC.hexdigest('SHA1', c(:api_secret), "#{verb.to_s.upcase} #{path} #{now.to_i}")
    api(verb, path+query, body, basic(c(:api_key),digest).merge('Date'=>now.iso8601))
  end
end

Certificates.register('active24', Certificates::DNSActive24)
