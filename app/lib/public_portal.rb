# frozen_string_literal: true

require_relative 'scgi'
require_relative 'portal'
require_relative 'portal_protocol'
require_relative 'request_block'

# Only the isolated portal handles the browser form, assets and HTML.
class PublicPortal
  include Scgi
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
  class ChannelLost < StandardError; end

  def initialize(channel)
    @channel = channel
    @prefixes = {}
  end

  def serve(client)
    fields = read_fields(client)
    raise Invalid unless fields['GATE_CHECK'] == '0'
    size = fields.fetch('CONTENT_LENGTH').to_i
    raise Invalid if size > AuthForm::LIMIT
    body = client.read(size)
    raise Invalid unless body && body.bytesize == size
    status, headers, response = dispatch(fields, body)
    if status == 403 && headers.key?(RequestBlock::HEADER)
      if fields['GATE_BLOCKS'] == '1'
        status = RequestBlock::INTERNAL
      else
        headers.delete(RequestBlock::HEADER)
      end
    end
    respond(client, status, headers, response, head:fields['METHOD'] == 'HEAD')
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
    raise Invalid unless METHODS.include?(method) && fields['SCHEME'] == 'https' && path.start_with?('/_gate/', '/_access/')
    data = client_data(fields)
    cookies = parse_cookies(fields, data)

    # The optional pre-login on a console host must leave /_gate/ and
    # the management CSRF cookie to the console itself.
    outer = path.start_with?('/_access/')
    name = path.delete_prefix(outer ? '/_access/' : '/_gate/')
    if ASSETS.key?(name)
      raise Invalid if method == 'POST'
      data['op'] = name == 'stream.js' ? 'stream_asset' : 'asset'
      status, headers = decide(data)
      return [status, headers, ''] unless status == 200
      type = name.end_with?('.css') ? 'text/css' : 'text/javascript'
      return [status, {'content-type'=>type}, ASSETS.fetch(name)]
    end
    raise Invalid unless PortalProtocol::ACTIONS.key?(name)
    csrf_prefix = outer ? '__Host-nrg_access=' : '__Host-csrf='
    csrf = cookies.find { |part| part.start_with?(csrf_prefix) }&.delete_prefix(csrf_prefix)
    fresh = !PortalProtocol::HEX.match?(csrf)
    data['op'] = name
    data['submit'] = method == 'POST' ? '1' : '0'
    if method == 'POST'
      raise Invalid if fresh
      origin = fields['ORIGIN'].to_s
      host = fields.fetch('HOST').downcase.delete_suffix(':443')
      raise Invalid unless origin.empty? || origin.downcase.delete_suffix(':443') == "https://#{host}"
      raise Invalid unless fields['HAS_QUERY'].to_s.empty?
      params = AuthForm.parse(body, fields['CONTENT_TYPE'])
      token = params.delete('_csrf')
      raise Invalid if token && token != csrf
      raise Invalid unless (fields['CSRF'].to_s.empty? ? token : fields['CSRF']) == csrf
      raise Invalid unless (params.keys - PortalProtocol::ACTIONS.fetch(name)).empty?
      AuthForm.envelope(params['_sealed']) if params.key?('_sealed')
      data.merge!(params)
      if outer && name == 'challenge'
        raise Invalid unless data['operation']&.start_with?('/_access/')
        data['operation'] = data['operation'].sub(%r{\A/_access/}, '/_gate/')
      end
    end
    data['csrf'] = fresh ? Random.urandom(32).unpack1('H*') : csrf
    status, headers, result = decide(data)
    if fresh
      headers['set-cookie'] = [*headers['set-cookie'], "#{csrf_prefix}#{data['csrf']}; path=/; secure; httponly; samesite=strict"]
    end
    headers['location'] = headers['location'].sub(%r{\A/_gate/}, '/_access/') if outer && headers['location']
    if result && result['page']
      headers['content-type'] = 'text/html; charset=utf-8'
      [status, headers, render(result, data['csrf'], outer)]
    elsif result && result['data']
      headers['content-type'] = 'application/json'
      [status, headers, JSON.generate(result['data'])]
    else
      [status, headers, '']
    end
  end

  def escape(value) = value.to_s.gsub(/[&<>"']/, HTML)

  def render(result, csrf, outer)
    page = Portal.new(result.fetch('page'), result.fetch('stage'), result.fetch('flags'))
    values = result.fetch('values')
    values['csrf'] = csrf
    template = page.html
    template = template.gsub('/_gate/', '/_access/') if outer
    template.gsub(/@@([a-z]+)@@/) do
      case (key = Regexp.last_match(1))
      when 'qr' then values.fetch(key)
      when 'codes' then values.fetch(key).map { |code| escape(code) }.join('</li><li class="text-break">')
      else escape(values.fetch(key))
      end
    end
  end

  def respond(client, status, headers, body, head:false)
    write_scgi(client, status, HEADERS.merge(headers), body, head:head)
  end
end
