# frozen_string_literal: true

# Angie appends a variable set of request fields to its diagnostic. Rebuild
# those fields individually. Never copy the untrusted tail into the log.
module AngieDiagnostic
  extend self
  KEY = /client|request(?:_line)?|host|upstream|server|referrer|subrequest/
  BOUNDARY = /, #{KEY}: /
  FIELD = /\G, (#{KEY}): (?:"([^"\r\n]*)"|([^",\r\n]*))(?=, |\z)/
  ADDRESS = /(?:[a-zA-Z0-9._*-]{1,253}|\[[0-9a-fA-F:.]{2,45}\])(?::\d{1,5})?/
  REDACTED = '[redacted]'

  def context(line, offset)
    fields = {}
    while (match = FIELD.match(line, offset))
      # Keep the existing sanitized log format for both Angie and legacy lines.
      name = match[1] == 'request_line' ? 'request' : match[1]
      break if fields.key?(name)
      fields[name] = match[2] || match[3]
      offset = match.end(0)
    end
    fields
  end

  # The diagnostic itself can quote a malformed header, certificate path,
  # username or request fragment even before the normal client/server fields.
  def clean_message(message)
    text = message.dup.force_encoding(Encoding::UTF_8).scrub
    text.sub!(/((?:header(?: line)?|request(?:[ _]line| body)?|cookie|authorization|password|token|secret|session|challenge|_sealed|_csrf|_form|api[-_]?key|passcode|code|totp|otp)\s*[:=]).*/i, '\1 [redacted]')
    text.sub!(/\b(Basic|Bearer)\s+\S+.*/i, '\1 [redacted]')
    text.gsub!(/((?<=conflicting server name )"#{ADDRESS}"|"[a-z_][a-z_0-9. ]{0,64}"(?= directive\b))|"[^"]*(?:"|\z)|'[^']*(?:'|\z)/i) do |quoted|
      Regexp.last_match(1) ? quoted : REDACTED
    end
    text.gsub!(%r{(?:unix:|[a-z]{1,12}://|(?<!\S)/)\S+}i) do |path|
      path[%r{/((?:angie|nginx|mime)[.]conf:\d+)\z}, 1] || REDACTED
    end
    text.sub!(/\?.*/, '?[redacted]')
    text.gsub!(/[[:cntrl:]\u2028\u2029]/, ' ')
    text.strip
  end

  def path(value, policy)
    return unless policy
    uri = value.partition('?').first
    return if uri.match?(%r{(?:/_gate/|/_access/|/login|/metrics|/api/|/code/|/key/|acme-challenge|[A-Za-z0-9_-]{32,})}i)
    policy.path(uri)
  end

  def field(name, value, policy)
    url = policy && policy.mode != 'disabled'
    case name
    when 'server'
      value if /\A#{ADDRESS}\z/.match?(value)
    when 'upstream', 'referrer'
      return unless url || name == 'upstream'
      match = %r{\A((?:https?|scgi|fastcgi|uwsgi)://#{ADDRESS})(/.*)?\z}.match(value)
      return unless match
      return match[1] unless url && name == 'upstream' && match[2]
      match[1] + path(match[2], policy).to_s
    when 'client'
      value if policy && /\A(?:[0-9a-fA-F:.]{2,45}|\[[0-9a-fA-F:.]{2,45}\])(?::\d{1,5})?\z/.match?(value)
    when 'host'
      value if url && /\A#{ADDRESS}\z/.match?(value)
    when 'request'
      match = %r{\A([A-Z]{2,12}) (\S+) (HTTP/[\d.]{1,8})\z}.match(value)
      return unless match && Logbook::METHODS.include?(match[1])
      "#{match[1]} #{path(match[2], policy) || REDACTED} #{match[3]}"
    when 'subrequest'
      path(value, policy)
    end
  end

  # Classify only Angie's own prefix, never request fields or backend text.
  def upstream_reason(message)
    case message
    when /\Aupstream SSL certificate does not match/i then 'upstream_certificate_name_mismatch'
    when /\Aupstream SSL certificate verify error: \(10:/i then 'upstream_certificate_expired'
    when /\Aupstream SSL certificate verify error: \(9:/i then 'upstream_certificate_not_yet_valid'
    when /\Aupstream SSL certificate verify error/i then 'upstream_certificate_untrusted'
    when /\Aupstream timed out/i then 'upstream_timeout'
    when /\Aconnect\(\) failed \(111:.*while connecting to upstream/i then 'upstream_connection_refused'
    when /\A(?:connect\(\) failed .*while connecting to upstream|no live upstreams)/i then 'upstream_connection_failed'
    when /\A(?:SSL_do_handshake|peer closed connection).*handshaking to upstream/i then 'upstream_tls_error'
    when /\Aupstream prematurely closed/i then 'upstream_closed'
    end
  end

  def render(prefix, message, fields, policy)
    text = "#{prefix.rstrip} #{clean_message(message)}"
    reason = upstream_reason(message)
    fields.each do |name, value|
      text << ", #{name}: #{field(name, value, policy) || REDACTED}"
    end
    text << " reason=#{reason}" if reason
    text
  end
end
