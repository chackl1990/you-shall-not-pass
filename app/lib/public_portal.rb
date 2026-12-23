# frozen_string_literal: true

require 'digest/sha2'
require 'socket'
require_relative 'portal'
require_relative 'portal_protocol'

# NGINX terminates HTTP and emits one SCGI netstring per connection. Only
# this sandbox handles client headers, form encoding, cookies and HTML.
class PublicPortal
  ASSETS = %w[form.css form.js auth.js stream.js].to_h do |name|
    [name, File.binread(File.join(__dir__, '..', 'public', name)).freeze]
  end.freeze
  HEADERS = {
    'cache-control'=>'no-store', 'referrer-policy'=>'same-origin',
    'x-content-type-options'=>'nosniff', 'x-frame-options'=>'DENY',
    'content-security-policy'=>"default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'"
  }.freeze
  HTML = {'&'=>'&amp;', '<'=>'&lt;', '>'=>'&gt;', '"'=>'&quot;', "'"=>'&#39;'}.freeze
  METHODS = %w[GET POST HEAD].freeze
  ADDRESSES = {'XFF'=>'xff', 'REAL_IP'=>'real', 'CF_IP'=>'cf'}.freeze
  CHECK_OK = "Status: 200 OK\r\nContent-Length: 0\r\n\r\n"
  GLOBAL_OK = "Status: 204 No Content\r\nContent-Length: 0\r\n\r\n"
  NEED_LOGIN = "Status: 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
  class Invalid < StandardError; end
  class ChannelLost < StandardError; end

  def initialize(channel)
    @channel = channel
    @prefixes = {}
  end

  def serve(client)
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
    raise Invalid unless fields['SCGI'] == '1' && /\A\d{1,5}\z/.match?(length) && length.to_i <= 32_768
    body = client.read(length.to_i)
    raise Invalid unless body && body.bytesize == length.to_i
    response = dispatch(fields, body)
    # auth_request consumes only status and specific decision headers.
    if fields['GATE_CHECK'] == '1' && response[1].empty?
      case response[0]
      when 200 then return client.write(CHECK_OK)
      when 204 then return client.write(GLOBAL_OK)
      when 401 then return client.write(NEED_LOGIN)
      end
    end
    respond(client, *response, head:fields['METHOD'] == 'HEAD')
  rescue Invalid, KeyError, ArgumentError
    respond(client, 403, {}, '')
  rescue ChannelLost
    raise
  rescue IOError, SystemCallError
    # Client disconnected. Never replay a credential or a stream grant.
    nil
  rescue StandardError, SyntaxError
    respond(client, 503, {}, '')
  end

  private

  def decide(data)
    raise Invalid unless PortalProtocol.valid?(data)
    begin
      PortalProtocol.write(@channel, data, PortalProtocol::REQUEST_LIMIT)
    rescue ArgumentError
      raise Invalid
    end
    PortalProtocol.read(@channel, PortalProtocol::RESPONSE_LIMIT)
  rescue Invalid
    raise
  rescue StandardError
    raise ChannelLost
  end

  def dispatch(fields, body)
    method = fields.fetch('METHOD')
    path = fields.fetch('PATH_INFO')
    scope = fields.fetch('GATE_SCOPE')
    data = {'scope'=>scope, 'peer'=>fields.fetch('GATE_IP')}
    ADDRESSES.each do |header, name|
      data[name] = fields[header] unless fields[header].to_s.empty?
    end
    raise Invalid unless METHODS.include?(method) && %w[https http].include?(fields['SCHEME'])
    check = fields.fetch('GATE_CHECK')
    if check == '1'
      raise Invalid unless method == 'GET' && path == '/_gate/check' && body.empty?
      if scope == 'global'
        data['op'] = 'global'
        return [decide(data).first, {}, '']
      end
    elsif check != '0' || fields['SCHEME'] != 'https' || !path.start_with?('/_gate/')
      raise Invalid
    end
    raw_cookie = fields['COOKIE'].to_s
    cookies = raw_cookie.empty? ? [] : raw_cookie.split(/[;,]/).map!(&:strip)
    if raw_cookie.include?('__Host-s_')
      @prefixes.clear if @prefixes.size >= 256
      prefix = @prefixes[scope] ||= "__Host-s_#{Digest::SHA256.hexdigest(scope)[0,12]}="
      token = cookies.find { |part| part.start_with?(prefix) }&.delete_prefix(prefix)
      data['session'] = token if PortalProtocol::SESSION.match?(token)
    end
    return authorize(fields, data, cookies) if check == '1'

    name = path.delete_prefix('/_gate/')
    if ASSETS.key?(name)
      raise Invalid if method == 'POST'
      data['op'] = name == 'stream.js' ? 'stream_asset' : 'asset'
      status = decide(data).first
      type = name.end_with?('.css') ? 'text/css' : 'text/javascript'
      return [status, {'content-type'=>type}, status == 200 ? ASSETS.fetch(name) : '']
    end
    raise Invalid unless PortalProtocol::ACTIONS.key?(name)
    csrf = cookies.find { |part| part.start_with?('__Host-csrf=') }&.delete_prefix('__Host-csrf=')
    fresh = !PortalProtocol::HEX.match?(csrf)
    data['op'] = name
    data['submit'] = method == 'POST' ? '1' : '0'
    if method == 'POST'
      raise Invalid if fresh
      origin = fields['ORIGIN'].to_s
      host = fields.fetch('HOST').downcase.delete_suffix(':443')
      raise Invalid unless origin.empty? || origin.downcase.delete_suffix(':443') == "https://#{host}"
      raise Invalid unless fields['CONTENT_TYPE'].to_s.split(';', 2).first.to_s.downcase == 'application/x-www-form-urlencoded'
      params = parse_form(body)
      supplied = fields['CSRF'].to_s.empty? ? params['_csrf'] : fields['CSRF']
      raise Invalid unless supplied == csrf
      data.merge!(params.slice(*PortalProtocol::ACTIONS.fetch(name)))
    end
    data['csrf'] = fresh ? Random.urandom(32).unpack1('H*') : csrf
    status, headers, result = decide(data)
    if fresh
      headers['set-cookie'] = [*headers['set-cookie'], "__Host-csrf=#{data['csrf']}; path=/; secure; httponly; samesite=strict"]
    end
    if result && result['page']
      headers['content-type'] = 'text/html; charset=utf-8'
      [status, headers, render(result, data['csrf'])]
    elsif result && result['data']
      headers['content-type'] = 'application/json'
      [status, headers, JSON.generate(result['data'])]
    else
      [status, headers, '']
    end
  end

  def authorize(fields, data, cookies)
    data['op'] = 'check'
    data['tls'] = fields['SCHEME'] == 'https' ? '1' : '0'
    selector = fields['GATE_LOCATION']
    data['selector'] = selector unless selector.to_s.empty?
    if data['tls'] == '1' && (basic = fields['AUTHORIZATION'].to_s[/\ABasic ([A-Za-z0-9+\/=]{1,2048})\z/i, 1])
      data['basic'] = basic
    end
    status, headers = decide(data)
    if status == 200 && !cookies.empty?
      cookies.reject! { |part| part.match?(/\A(?:__Host-(?:csrf=|s_[a-f0-9]{12}=|nrg_)|nrg_)/i) }
      headers['x-gate-cookie'] = cookies.join('; ') unless cookies.empty?
    end
    [status, headers, '']
  end

  def parse_form(body)
    parts = body.split('&', 12)
    raise Invalid if parts.size >= 12
    params = {}
    parts.each do |part|
      key, value = part.split('=', 2)
      raise Invalid unless value && !params.key?(key) && key.match?(/\A[a-z_]{1,32}\z/)
      decoded = value.tr('+',' ').gsub(/%([a-fA-F0-9]{2})/) { [$1].pack('H2') }.force_encoding('UTF-8')
      raise Invalid unless decoded.valid_encoding? && !decoded.match?(/[\x00-\x1f\x7f]/)
      params[key] = decoded
    end
    params
  end

  def escape(value) = value.to_s.gsub(/[&<>"']/, HTML)

  def render(result, csrf)
    page = Portal.new(result.fetch('page'), result.fetch('stage'), result.fetch('flags'))
    values = result.fetch('values')
    values['csrf'] = csrf
    page.html.gsub(/@@([a-z]+)@@/) do
      case (key = Regexp.last_match(1))
      when 'qr' then values.fetch(key)
      when 'codes' then values.fetch(key).map { |code| escape(code) }.join('</li><li class="text-break">')
      else escape(values.fetch(key))
      end
    end
  end

  def respond(client, status, headers, body, head:false)
    output = +"Status: #{Integer(status)}\r\nContent-Length: #{body.bytesize}\r\n"
    HEADERS.merge(headers).each do |name, values|
      Array(values).each do |value|
        raise Invalid if value.match?(/[\x00-\x1f\x7f]/)
        output << "#{name}: #{value}\r\n"
      end
    end
    client.write(output, "\r\n", head ? '' : body)
  end
end
