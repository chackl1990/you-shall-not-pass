# frozen_string_literal: true

require 'socket'
require 'time'
require 'timeout'
require 'openssl'

# Manual admin diagnostic. Never relay an inbound header, follow a redirect,
# return response content or send HTTP before checking the peer identity.
module UpstreamProbe
  extend self
  LOCK = Mutex.new

  def run(input)
    return {reason:'probe_busy'} unless LOCK.try_lock
    begin
      inspect_target(input)
    ensure
      LOCK.unlock
    end
  end

  def inspect_target(input)
    result = {}
    return {reason:'invalid_destination_or_ca'} unless input['target'].is_a?(String)
    Proxy.upstream(input)
    target, _, suffix = input['target'].partition('/')
    target = Proxy.host(target)
    name = Proxy.upstream_tls_name(input)
    name = target if name.empty?
    authority = Proxy.upstream_authority(input)
    authority = Proxy.endpoint(Proxy.host(input['domain'])) if authority.empty?
    result[:host] = authority
    pem = Proxy.upstream_ca(input)
    phase = 'connect'
    Timeout.timeout(7) do
      socket = Socket.tcp(target, Proxy.port(input['port']), connect_timeout: 3, resolv_timeout: 2)
      begin
        io = socket
        if input['scheme'] == 'https'
          phase = 'tls'
          # Collect even a rejected leaf. Validate the chain and identity
          # separately before deciding whether the fixed GET is allowed.
          tls = OpenSSL::SSL::SSLSocket.new(socket, OpenSSL::SSL::SSLContext.new)
          tls.hostname = name unless name.match?(/\A[0-9.]+\z/) || name.include?(':')
          tls.connect
          io = tls
          cert = tls.peer_cert
          result[:certificate] = {
            subject: cert.subject.to_s.scrub[0,256], issuer: cert.issuer.to_s.scrub[0,256],
            names: cert.extensions.find { |ext| ext.oid == 'subjectAltName' }&.value.to_s.scrub[0,512],
            from: cert.not_before.utc.iso8601, until: cert.not_after.utc.iso8601,
            fingerprint: Digest::SHA256.hexdigest(cert.to_der)
          }
          store = OpenSSL::X509::Store.new
          store.purpose = OpenSSL::X509::PURPOSE_SSL_SERVER
          if pem.empty?
            store.set_default_paths
          else
            OpenSSL::X509::Certificate.load(pem).each { |ca| store.add_cert(ca) }
          end
          issues = result[:issues] = []
          unless store.verify(cert, tls.peer_cert_chain.drop(1))
            issues << case store.error
                      when OpenSSL::X509::V_ERR_CERT_HAS_EXPIRED then 'upstream_certificate_expired'
                      when OpenSSL::X509::V_ERR_CERT_NOT_YET_VALID then 'upstream_certificate_not_yet_valid'
                      else 'upstream_certificate_untrusted'
                      end
          end
          issues << 'upstream_certificate_name_mismatch' unless OpenSSL::SSL.verify_certificate_identity(cert, name)
          return result.merge(reason:issues.first) if issues.any? && input['allow_invalid'] != '1'
        end
        phase = 'response'
        io.write("GET /#{suffix} HTTP/1.1\r\nHost: #{authority}\r\nConnection: close\r\n\r\n")
        header = +''.b
        until header.include?("\r\n\r\n")
          header << io.readpartial(4096)
          raise IOError if header.bytesize > 32_768
        end
        head, _, body = header.partition("\r\n\r\n")
        status = head[/\AHTTP\/1\.[01] (\d{3})\b/, 1]
        raise IOError unless status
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
