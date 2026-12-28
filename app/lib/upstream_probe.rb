# frozen_string_literal: true

require 'socket'
require 'time'
require 'timeout'
require 'openssl'
require 'tmpdir'
require 'securerandom'

# Manual admin diagnostic. Never relay an inbound header, follow a redirect,
# return response content or send HTTP before checking the peer identity.
module UpstreamProbe
  extend self
  LOCK = Mutex.new

  def run(input)
    return {reason:'probe_busy'} unless LOCK.try_lock
    begin
      probe_protocols(input)
    ensure
      LOCK.unlock
    end
  end

  # OpenSSL can construct a partial path even for an unknown issuer. A peer
  # can also send unrelated certificates. Only export linked CA certificates.
  def describe_chain(peer, path, local_source)
    path = Array(path)
    linked = 0
    path.each_cons(2) do |child, issuer|
      break unless child.issuer == issuer.subject && child.verify(issuer.public_key)
      linked += 1
    end
    sent = peer.to_h { |cert| [cert.to_der, true] }
    now = Time.now
    budget = 65_536
    (path + peer).uniq(&:to_der).each_with_index.map do |cert, index|
      der = cert.to_der
      ca = cert.extensions.any? { |ext| ext.oid == 'basicConstraints' && ext.value.split(',').map(&:strip).include?('CA:TRUE') }
      root = ca && cert.subject == cert.issuer && cert.verify(cert.public_key)
      role = if index.zero?
               'Server certificate'
             elsif index > linked || !ca
               'Additional certificate'
             elsif root
               'Root CA'
             else
               'Intermediate CA'
             end
      info = {
        role: role, source: sent.key?(der) ? 'Server' : local_source,
        subject: cert.subject.to_s.scrub[0,256], issuer: cert.issuer.to_s.scrub[0,256],
        names: cert.extensions.find { |ext| ext.oid == 'subjectAltName' }&.value.to_s.scrub[0,512],
        from: cert.not_before.utc.iso8601, until: cert.not_after.utc.iso8601,
        fingerprint: Digest::SHA256.hexdigest(der)
      }
      if index.between?(1, linked) && ca && now.between?(cert.not_before, cert.not_after)
        pem = cert.to_pem
        if pem.bytesize <= budget
          info[:pem] = pem
          budget -= pem.bytesize
        end
      end
      info
    end
  end

  # One manual test at a time. Each transport has its own deadline so a
  # blocked UDP port or failed TCP handshake cannot mask another result.
  def probe_protocols(input)
    return {reason:'invalid_destination_or_ca'} unless input['target'].is_a?(String)
    Proxy.upstream(input)
    target, _, suffix = input['target'].partition('/')
    target = Proxy.host(target)
    name = Proxy.upstream_tls_name(input)
    name = target if name.empty?
    authority = Proxy.upstream_authority(input)
    authority = Proxy.endpoint(Proxy.host(input['domain'].to_s.partition('/').first)) if authority.empty?
    pem = Proxy.upstream_ca(input)
    path = "/#{suffix}"
    ws = input.fetch('websocket_path', '')
    return {reason:'invalid_websocket_path'} unless ws.is_a?(String) && ws.bytesize <= 1024
    return {reason:'invalid_websocket_path'} unless ws.empty? || (Proxy::SAFE_PATH.match?(ws) && !ws.include?('/../'))
    ws = path if ws.empty?
    args = {target:target, name:name, authority:authority, pem:pem, port:Proxy.port(input['port']),
            secure:input['scheme'] == 'https', allow_invalid:input['allow_invalid'] == '1'}
    jobs = {}
    begin
      if args[:secure]
        %w[2 3].each { |v| jobs[v] = Thread.new { modern_http(v, path, **args) } }
      end
      jobs['ws'] = Thread.new { tcp_probe(ws, websocket:true, **args) }
      result = tcp_probe(path, websocket:false, **args)
      result[:host] = authority
      protocols = result[:protocols] = {'1.1'=>result.delete(:protocol) || {reason:result[:reason]}}
      %w[2 3].each { |v| protocols[v] = jobs[v] ? jobs[v].value : {reason:'requires_https'} }
      socket = jobs['ws'].value
      protocols['ws'] = socket[:protocol] || {reason:socket[:reason]}
      result
    ensure
      jobs.each_value(&:join)
    end
  rescue ArgumentError, TypeError
    {reason:'invalid_destination_or_ca'}
  end

  # Use only the system client. No shell, user config, environment proxies,
  # redirects or response content. The URL names the TLS identity while
  # --connect-to pins the actual backend and Host retains the virtual host.
  def modern_http(version, path, target:, name:, authority:, pem:, port:, allow_invalid:, **)
    binary = '/usr/bin/curl'
    return {reason:'client_unavailable'} unless File.executable?(binary) && File.realpath(binary) == binary
    mode = version == '3' ? '--http3-only' : '--http2-prior-knowledge'
    args = [binary, '-q', '--silent', '--noproxy', '*', '--proto', '=https', '--globoff',
            '--max-time', '4', '--connect-timeout', '3', mode, '--head', '--output', '/dev/null',
            '--write-out', '%{http_version} %{response_code}', '--header', "Host: #{authority}",
            '--connect-to', "::#{Proxy.endpoint(target)}:#{port}",
            '--url', "https://#{Proxy.endpoint(name)}:#{port}#{path}"]
    args << '--insecure' if allow_invalid
    if !allow_invalid && !pem.empty?
      return Dir.mktmpdir('probe-') do |dir|
        file = File.join(dir, 'ca.pem')
        File.write(file, pem, perm:0o600)
        curl_result(args + ['--cacert', file, '--capath', dir], version)
      end
    end
    curl_result(args, version)
  rescue SystemCallError, IOError, ArgumentError
    {reason:'client_unavailable'}
  end

  def curl_result(args, version)
    output = IO.popen([{}, *args, unsetenv_others:true, err:File::NULL, in:File::NULL], &:read)
    code = $?.exitstatus
    actual, status = output.split
    if code == 0 && status.to_s.match?(/\A[1-5][0-9]{2}\z/)
      return {confirmed:actual == version, status:status.to_i}
    end
    reason = case code
             when 2, 4 then 'client_unavailable'
             when 6 then 'dns_error'
             when 7 then 'connection_failed'
             when 28 then 'timeout'
             when 60, 77 then 'certificate_check_failed'
             when 35 then 'tls_handshake_failed'
             when 95, 96 then 'quic_failed'
             else 'no_protocol_response'
             end
    {reason:reason}
  end

  def tcp_probe(path, websocket:, target:, name:, authority:, pem:, port:, secure:, allow_invalid:)
    result = {}
    phase = 'connect'
    Timeout.timeout(7) do
      socket = Socket.tcp(target, port, connect_timeout: 3, resolv_timeout: 2)
      begin
        io = socket
        if secure
          phase = 'tls'
          # Collect even a rejected leaf. Validate the chain and identity
          # separately before deciding whether the fixed GET is allowed.
          context = OpenSSL::SSL::SSLContext.new
          context.alpn_protocols = ['http/1.1']
          tls = OpenSSL::SSL::SSLSocket.new(socket, context)
          tls.hostname = name unless name.match?(/\A[0-9.]+\z/) || name.include?(':')
          tls.connect
          io = tls
          cert = tls.peer_cert
          peer = tls.peer_cert_chain
          store = OpenSSL::X509::Store.new
          store.purpose = OpenSSL::X509::PURPOSE_SSL_SERVER
          if pem.empty?
            store.set_default_paths
          else
            OpenSSL::X509::Certificate.load(pem).each { |ca| store.add_cert(ca) }
          end
          issues = result[:issues] = []
          verified = store.verify(cert, peer.drop(1))
          unless websocket
            chain = describe_chain(peer, store.chain, pem.empty? ? 'System trust' : 'Private CA bundle')
            result[:chain] = chain
            result[:certificate] = chain.first
          end
          unless verified
            issues << case store.error
                      when OpenSSL::X509::V_ERR_CERT_HAS_EXPIRED then 'upstream_certificate_expired'
                      when OpenSSL::X509::V_ERR_CERT_NOT_YET_VALID then 'upstream_certificate_not_yet_valid'
                      else 'upstream_certificate_untrusted'
                      end
          end
          issues << 'upstream_certificate_name_mismatch' unless OpenSSL::SSL.verify_certificate_identity(cert, name)
          return result.merge(reason:issues.first) if issues.any? && !allow_invalid
        end
        phase = 'response'
        if websocket
          key = SecureRandom.base64(16)
          extra = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: #{key}"
        else
          extra = 'Connection: close'
        end
        io.write("GET #{path} HTTP/1.1\r\nHost: #{authority}\r\n#{extra}\r\n\r\n")
        header = +''.b
        until header.include?("\r\n\r\n")
          header << io.readpartial(4096)
          raise IOError if header.bytesize > 32_768
        end
        head, _, body = header.partition("\r\n\r\n")
        status = head[/\AHTTP\/1\.[01] (\d{3})\b/, 1]
        raise IOError unless status
        confirmed = head.start_with?('HTTP/1.1 ')
        if websocket
          expected = OpenSSL::Digest::SHA1.base64digest(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
          fields = head.split("\r\n").drop(1).group_by { |line| line.partition(':').first.downcase }
          values = ->(name) { Array(fields[name]).map { |line| line.partition(':').last.strip } }
          confirmed &&= status == '101' && values.call('upgrade').map(&:downcase) == ['websocket'] &&
                        values.call('connection').join(',').downcase.split(',').map(&:strip).include?('upgrade') &&
                        values.call('sec-websocket-accept') == [expected]
          return {protocol:{confirmed:confirmed, status:status.to_i}}
        end
        result[:protocol] = {confirmed:confirmed, status:status.to_i}
        result[:status] = status.to_i
        if status == '200'
          empty = if head.match?(/^Transfer-Encoding: *chunked\r?$/i)
                    body << io.readpartial(32) until body.include?("\r\n") || body.size > 64
                    body.match?(/\A0+(?:;|\r\n)/)
                  elsif head.match?(/^Content-Length: *0+\r?$/i)
                    true
                  else
                    body.empty? && io.read(1).nil?
                  end
          result[:reason] = 'upstream_empty_response' if empty
        end
      ensure
        begin
          tls&.sysclose
        rescue IOError, SystemCallError, OpenSSL::SSL::SSLError
          # The peer may have already closed the connection.
        ensure
          socket.close
        end
      end
    end
    result
  rescue Timeout::Error, Errno::ETIMEDOUT
    result.merge(reason:"upstream_#{phase}_timeout")
  rescue SocketError
    result.merge(reason:'upstream_dns_error')
  rescue OpenSSL::OpenSSLError
    result.merge(reason:'upstream_tls_error')
  rescue Errno::ECONNREFUSED
    result.merge(reason:'upstream_connection_refused')
  rescue SystemCallError, IOError
    result.merge(reason:"upstream_#{phase}_error")
  rescue ArgumentError, TypeError
    {reason:'invalid_destination_or_ca'}
  end
end
