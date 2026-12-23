# frozen_string_literal: true

require 'digest/sha2'
require 'socket'

# NGINX creates one bounded SCGI netstring per connection. Only the portal
# reader consumes a request body. Access checks are always metadata only.
module Scgi
  class Invalid < StandardError; end
  ADDRESSES = {'XFF'=>'xff', 'REAL_IP'=>'real', 'CF_IP'=>'cf'}.freeze

  private

  def read_fields(client)
    client.timeout = 5
    header = client.gets(':', 7)
    raise Invalid unless /\A[1-9]\d{0,4}:\z/.match?(header) && header.to_i <= 32_768
    raw = client.read(header.to_i)
    raise Invalid unless raw && raw.bytesize == header.to_i && raw.end_with?("\0") && client.read(1) == ','
    parts = raw.split("\0", -1)
    parts.pop
    raise Invalid unless parts.size.even? && parts.size <= 40 && parts.first == 'CONTENT_LENGTH'
    fields = {}
    parts.each_slice(2) do |key, value|
      raise Invalid if fields.key?(key) || value.match?(/[\r\n]/)
      fields[key] = value
    end
    length = fields.fetch('CONTENT_LENGTH')
    raise Invalid unless fields['SCGI'] == '1' && /\A\d{1,19}\z/.match?(length)
    fields
  end

  def client_data(fields)
    scope = fields.fetch('GATE_SCOPE')
    data = {'scope'=>scope, 'peer'=>fields.fetch('GATE_IP')}
    ADDRESSES.each do |header, name|
      data[name] = fields[header] unless fields[header].to_s.empty?
    end
    data
  end

  def parse_cookies(fields, data)
    scope = data['scope']
    raw_cookie = fields['COOKIE'].to_s
    cookies = raw_cookie.empty? ? [] : raw_cookie.split(/[;,]/).map!(&:strip)
    if raw_cookie.include?('__Host-s_')
      @prefixes.clear if @prefixes.size >= 256
      prefix = @prefixes[scope] ||= "__Host-s_#{Digest::SHA256.hexdigest(scope)[0,12]}="
      token = cookies.find { |part| part.start_with?(prefix) }&.delete_prefix(prefix)
      data['session'] = token if PortalProtocol::SESSION.match?(token)
    end
    cookies
  end

  def write_scgi(client, status, headers, body = '', head: false)
    output = +"Status: #{Integer(status)}\r\nContent-Length: #{body.bytesize}\r\n"
    headers.each do |name, values|
      Array(values).each do |value|
        raise Invalid if value.match?(/[\x00-\x1f\x7f]/)
        output << "#{name}: #{value}\r\n"
      end
    end
    client.write(output, "\r\n", head ? '' : body)
  end
end
