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
          chain = describe_chain(peer, store.chain, pem.empty? ? 'System trust' : 'Private CA bundle')
          result[:chain] = chain
          result[:certificate] = chain.first
          unless verified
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
