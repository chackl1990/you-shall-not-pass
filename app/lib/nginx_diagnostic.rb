# frozen_string_literal: true

# NGINX appends a variable set of request fields to its diagnostic. Rebuild
# those fields individually. Never copy the untrusted tail into the log.
module NginxDiagnostic
  extend self
  BOUNDARY = /, (?:client|request|host|upstream|server|referrer|subrequest): /
  FIELD = /\G, (client|request|host|upstream|server|referrer|subrequest): (?:"([^"\r\n]*)"|([^",\r\n]*))(?=, |\z)/
  ADDRESS = /(?:[a-zA-Z0-9._*-]{1,253}|\[[0-9a-fA-F:.]{2,45}\])(?::\d{1,5})?/
  REDACTED = '[redacted]'

  def context(line, offset)
    fields = {}
    while (match = FIELD.match(line, offset))
      name = match[1]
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
    text.sub!(/((?:header(?: line)?|request(?: line| body)?|cookie|authorization|password|token|secret|session|challenge|_sealed|_csrf|api[-_]?key|passcode|code|totp|otp)\s*[:=]).*/i, '\1 [redacted]')
    text.sub!(/\b(Basic|Bearer)\s+\S+.*/i, '\1 [redacted]')
    text.gsub!(/((?<=conflicting server name )"#{ADDRESS}"|"[a-z_][a-z_0-9. ]{0,64}"(?= directive\b))|"[^"]*(?:"|\z)|'[^']*(?:'|\z)/i) do |quoted|
      Regexp.last_match(1) ? quoted : REDACTED
    end
    text.gsub!(%r{(?:unix:|[a-z]{1,12}://|(?<!\S)/)\S+}i) do |path|
      path[%r{/((?:nginx|mime)[.]conf:\d+)\z}, 1] || REDACTED
    end
    text.sub!(/\?.*/, '?[redacted]')
    text.gsub!(/[[:cntrl:]\u2028\u2029]/, ' ')
    text.strip
  end

  def path(value)
    uri = value.partition('?').first
    return REDACTED unless uri.start_with?('/') && AccessArchive.safe_url("http://local#{uri}")
    return REDACTED if uri.match?(%r{(?:/_gate/|/_access/|/login|/metrics|/api/|/code/|/key/|[A-Za-z0-9_-]{32,})}i)
    uri
  end

  def field(name, value, persist)
    case name
    when 'server'
      value if /\A#{ADDRESS}\z/.match?(value)
    when 'upstream', 'referrer'
      return unless persist || name == 'upstream'
      match = %r{\A((?:https?|scgi|fastcgi|uwsgi)://#{ADDRESS})(/.*)?\z}.match(value)
      return unless match
      return match[1] unless persist && name == 'upstream' && match[2]
      match[1] + path(match[2])
    when 'client'
      value if persist && /\A(?:[0-9a-fA-F:.]{2,45}|\[[0-9a-fA-F:.]{2,45}\])(?::\d{1,5})?\z/.match?(value)
    when 'host'
      value if persist && /\A#{ADDRESS}\z/.match?(value)
    when 'request'
      match = %r{\A([A-Z]{2,12}) (\S+) (HTTP/[\d.]{1,8})\z}.match(value)
      return unless match && Logbook::METHODS.include?(match[1])
      "#{match[1]} #{persist ? path(match[2]) : REDACTED} #{match[3]}"
    when 'subrequest'
      path(value) if persist
    end
  end

  def render(prefix, message, fields, persist)
    text = "#{prefix.rstrip} #{clean_message(message)}"
    fields.each do |name, value|
      text << ", #{name}: #{field(name, value, persist) || REDACTED}"
    end
    text
  end
end
