# frozen_string_literal: true

require_relative 'scgi'
require_relative 'portal_policy'

# Private NGINX auth_request listener in Ruby-Management. It has no Rack
# router, form parser or public API. Workers sleep in accept or on the lock.
class AccessListener
  def initialize
    port = ENV['NRG_CHECK_PORT']
    raise ArgumentError if ENV['YSNP_CONTAINER'] && port
    if port
      @server = TCPServer.new('127.0.0.1', Integer(port))
    else
      @path = File.join(Store.data, 'run', 'checks.sock')
      File.unlink(@path) if File.socket?(@path)
      @server = UNIXServer.new(@path)
      File.chmod(0o600, @path)
    end
    @accept = Mutex.new
    @threads = Array.new(PortalProtocol::WORKERS) { Thread.new { listen } }
  end

  def alive? = !@server.closed? && @threads.all?(&:alive?)

  def stop
    Store.invalidate_acl
    @server.close
    @threads.each { |thread| thread.join(0.1) }
    File.unlink(@path) if @path && File.socket?(@path)
  end

  private

  def listen
    Thread.current.name = 'nginx-access'
    worker = Worker.new
    until @server.closed?
      begin
        client = @accept.synchronize { @server.accept }
        worker.serve(client)
      rescue IOError, SystemCallError
        # A disconnected client is harmless. Back off on accept failures.
        sleep 0.1 unless client || @server.closed?
      ensure
        client&.close
        client = nil
      end
    end
  end

  class Worker
    include Scgi
    FIELDS = %w[CONTENT_LENGTH SCGI GATE_SCOPE GATE_CHECK GATE_IP GATE_LOCATION GATE_REDIRECT SCHEME
                XFF REAL_IP CF_IP COOKIE AUTHORIZATION BASIC_PROMPT].freeze
    EMPTY = {
      200=>"Status: 200 OK\r\nContent-Length: 0\r\n\r\n",
      204=>"Status: 204 No Content\r\nContent-Length: 0\r\n\r\n",
      401=>"Status: 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
      403=>"Status: 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
    }.freeze

    def initialize
      @prefixes = {}
    end

    def serve(client)
      # With scgi_pass_request_body off, NGINX 1.30 can still report the
      # original Content-Length. There are never any body bytes to wait for.
      failure = :malformed_frame
      fields = read_fields(client)
      # Workers using the previous config can include NGINX's implicit
      # HTTP_HOST. Never use a request hostname to select the access policy.
      fields.delete('HTTP_HOST')
      failure = :check_fields
      raise Invalid unless fields['GATE_CHECK'] == '1' && (fields.keys - FIELDS).empty?
      failure = :invalid_scheme
      raise Invalid unless %w[https http].include?(fields['SCHEME'])
      failure = :invalid_metadata
      status, headers = authorize(fields)
      return client.write(EMPTY[status]) if headers.empty? && EMPTY.key?(status)
      write_scgi(client, status, headers)
    rescue Invalid, KeyError, ArgumentError
      Logbook.access_denied(fields&.[]('GATE_SCOPE'), failure)
      client.write(EMPTY.fetch(403))
    rescue IOError, SystemCallError
      nil
    rescue StandardError
      write_scgi(client, 503, {})
    end

    private

    def authorize(fields)
      data = client_data(fields)
      if data['scope'] == 'global'
        data['op'] = 'global'
        return PortalPolicy.new.call(data, access: true)
      end
      selector = fields['GATE_LOCATION']
      data['selector'] = selector unless selector.to_s.empty?
      if fields['GATE_REDIRECT'] == '1'
        data['op'] = 'redirect'
        policy = PortalPolicy.new
        status, headers = policy.call(data, access: true)
        headers['x-gate-visitor'] = policy.verified_visitor if policy.verified_visitor
        return [status, headers]
      end
      data['op'] = 'check'
      data['tls'] = fields['SCHEME'] == 'https' ? '1' : '0'
      if data['tls'] == '1' && (basic = fields['AUTHORIZATION'].to_s[/\ABasic ([A-Za-z0-9+\/=]{1,2048})\z/i, 1])
        data['basic'] = basic
      end
      cookies = parse_cookies(fields, data) unless fields['COOKIE'].to_s.empty?
      policy = PortalPolicy.new
      status, headers = policy.call(data, access: true)
      # Signal the first Basic challenge separately so only failures incur
      # the event-driven NGINX delay. Older configs still expect a 401.
      if status == 401 && headers['www-authenticate'] && fields['BASIC_PROMPT'] == '1' && fields['AUTHORIZATION'].to_s.empty?
        status = 403
        headers = {'x-gate-redirect'=>'prompt'}
      end
      # Keep the verified address for logging even when a host rule denies access.
      headers['x-gate-visitor'] = policy.verified_visitor if policy.verified_visitor
      if status == 200 && cookies
        cookies.reject! { |part| part.match?(/\A(?:__Host-(?:csrf=|s_[a-f0-9]{12}=|nrg_)|nrg_)/i) }
        headers['x-gate-cookie'] = cookies.join('; ') unless cookies.empty?
      end
      [status, headers]
    end
  end
end
