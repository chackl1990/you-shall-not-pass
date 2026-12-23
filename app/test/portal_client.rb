# frozen_string_literal: true

require 'socket'
require 'uri'
require_relative '../lib/portal_process'
require_relative '../lib/access_listener'

# Exercise the isolated child with the same SCGI fields NGINX emits.
module PortalClient
  Response = Struct.new(:status, :headers, :body) do
    def [](name) = headers[name.downcase]
  end

  def start_public
    return @public if @public
    @previous_check_port = ENV['NRG_CHECK_PORT']
    if ENV['YSNP_CONTAINER']
      ENV.delete('NRG_CHECK_PORT')
    else
      TCPServer.open('127.0.0.1', 0) { |s| ENV['NRG_CHECK_PORT'] = s.local_address.ip_port.to_s }
    end
    @checks = AccessListener.new
    @previous_public_port = ENV['NRG_PUBLIC_PORT']
    if ENV['YSNP_CONTAINER']
      ENV.delete('NRG_PUBLIC_PORT')
    else
      TCPServer.open('127.0.0.1', 0) { |s| ENV['NRG_PUBLIC_PORT'] = s.local_address.ip_port.to_s }
    end
    @public_path = File.join(Store.data, 'run', 'public.sock')
    @public = PortalProcess.new(public_socket: @public_path)
  end

  def teardown
    @public&.stop
    @checks&.stop
  ensure
    ENV['NRG_CHECK_PORT'] = @previous_check_port if defined?(@previous_check_port)
    ENV['NRG_PUBLIC_PORT'] = @previous_public_port if defined?(@previous_public_port)
    super
  end

  def portal_connect(check: false)
    start_public
    port = ENV[check ? 'NRG_CHECK_PORT' : 'NRG_PUBLIC_PORT']
    path = check ? File.join(Store.data, 'run', 'checks.sock') : @public_path
    address = port ? Addrinfo.tcp('127.0.0.1', port) : Addrinfo.unix(path)
    address.connect(timeout: 3) do |socket|
      socket.timeout = 15
      yield socket
    end
  end

  def portal_request(method, path, scope:, ip: '192.0.2.1', token: nil, params: {}, csrf: true, check: false, headers: {})
    params = params.merge('_csrf'=>'a'*64) if csrf && method == 'POST'
    data = check ? '' : URI.encode_www_form(params)
    fields = {
      'CONTENT_LENGTH'=>data.bytesize.to_s, 'SCGI'=>'1', 'GATE_SCOPE'=>scope, 'GATE_CHECK'=>check ? '1' : '0',
      'GATE_IP'=>ip, 'GATE_LOCATION'=>'', 'SCHEME'=>'https', 'XFF'=>'', 'REAL_IP'=>'', 'CF_IP'=>''
    }
    unless scope == 'global'
      cookie = "__Host-csrf=#{'a'*64}"
      cookie << "; __Host-s_#{Identity.digest(scope)[0,12]}=#{token}" if token
      fields['COOKIE'] = cookie
    end
    unless check
      fields.merge!('METHOD'=>method, 'PATH_INFO'=>path, 'HOST'=>'portal.test', 'ORIGIN'=>'', 'CSRF'=>'',
                    'CONTENT_TYPE'=>method == 'POST' ? 'application/x-www-form-urlencoded' : '')
    end
    frame = fields.merge(headers).compact.map { |key, value| "#{key}\0#{value}\0" }.join
    reply = portal_connect(check:check) do |socket|
      socket.write("#{frame.bytesize}:", frame, ',', data)
      socket.read
    end
    raw, body = reply.force_encoding('UTF-8').split("\r\n\r\n", 2)
    values = {}
    raw.split("\r\n").each do |line|
      key, value = line.split(': ', 2)
      key = key.downcase
      values[key] = values.key?(key) ? [*values[key], value] : value
    end
    Response.new(Integer(values.fetch('status').split.first), values, body)
  end
end
