# frozen_string_literal: true

# Apply to new events only. Compile the same literal markers for NGINX and
# the Ruby reader at configuration time, never in the request loop.
class AccessURL
  MODES = {'disabled'=>'Disabled URL', 'domain'=>'Domain only',
           'sanitized'=>'Domain and sanitized path', 'allowlist'=>'Domain and allowlisted paths'}.freeze
  DEFAULT = 'sanitized'
  MARKERS = %w[token password secret session reset invite oauth challenge passcode code
               api-key api_key apikey key _sealed _csrf _form verification activate recover totp].freeze
  REDACTED = '/[redacted]'
  ACME = '/.well-known/acme-challenge/[redacted]'
  # Angie normalizes $host to lowercase and strips the port and trailing dot.
  # Require a DNS label containing a letter and bound the whole name.
  HOST_LABEL = /[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/
  REQUEST_HOST = /(?=[a-z0-9.-]{1,253}\z)(?=[0-9.-]*[a-z])#{HOST_LABEL.source}(?:[.]#{HOST_LABEL.source})*/
  ADDRESS = /(?:[a-zA-Z0-9._-]{1,253}|\[[0-9a-fA-F:]{2,45}\])(?::\d{1,5})?/
  ORIGIN = %r{https?://#{ADDRESS}}
  URL = %r{#{ORIGIN}(?:/[a-zA-Z0-9._~+%/,:!=\[\]-]{0,1023})?}
  INPUT = /\A#{URL}\z/
  PATH = %r{\A/[a-zA-Z0-9._~+/,:!=-]{0,1023}\z}

  def self.markers(settings, nginx: false)
    extra = settings.fetch('access_log_redact_terms', [])
    unless extra.is_a?(Array) && extra.size <= 32 && extra.all? { |s| s.is_a?(String) && /\A[a-zA-Z0-9._-]{1,64}\z/.match?(s) }
      raise ArgumentError, 'Enter up to 32 additional URL terms, each 1–64 letters, digits, dots, underscores or hyphens.'
    end
    # Quoting the entire literal keeps even a long run of dots within the
    # NGINX configuration token limit. Validated values cannot end the quote.
    custom = extra.map { |s| nginx ? "\\Q#{s}\\E" : Regexp.escape(s) }
    "(?:#{(MARKERS + custom).join('|')}|(?:auth|otp)(?=/|$))"
  end

  def self.mode(item)
    mode = item.fetch('access_log_url', DEFAULT)
    raise ArgumentError, 'Choose an access log URL option.' unless MODES.key?(mode)
    paths = item.fetch('access_log_paths', [])
    valid = paths.is_a?(Array) && paths.size <= 64 && paths.all? do |s|
      s.is_a?(String) && s.bytesize <= 256 && PATH.match?(s) &&
        !s.include?('//') && !s.split('/').intersect?(%w[. ..])
    end
    unless valid
      raise ArgumentError, 'Enter up to 64 exact URL paths starting with /, each at most 256 characters. Omit queries, escapes and wildcards.'
    end
    if mode == 'allowlist' && paths.empty?
      raise ArgumentError, 'Enter at least one allowed path or choose Domain only.'
    end
    mode
  end

  attr_reader :mode

  def initialize(item, marker)
    @mode = AccessURL.mode(item)
    @marker = marker
    @allowed = item['access_log_paths'].to_h { |s| [s, true] }.freeze if @mode == 'allowlist'
  end

  def path(uri)
    return if @mode == 'disabled' || @mode == 'domain'
    return if @allowed && !@allowed.key?(uri)
    return uri if uri == ACME || uri == REDACTED
    input = uri.end_with?(REDACTED) ? uri.delete_suffix(REDACTED) : uri
    return REDACTED unless PATH.match?(input)
    match = @marker.match(input)
    return uri unless match
    return if @allowed
    prefix = uri.byteslice(0, match.end(0))
    prefix.bytesize + REDACTED.bytesize <= 1024 ? prefix + REDACTED : REDACTED
  end

  def filter(value)
    return if @mode == 'disabled' || !value.is_a?(String) || value.bytesize > 1400 || !value.ascii_only?
    return unless INPUT.match?(value)
    # The origin always begins with http:// or https://. On the common
    # unchanged path, copy the URL once to detach it from the input chunk.
    slash = value.index('/', 8)
    return +''.b << value unless slash
    return value.byteslice(0, slash).b if @mode == 'domain'
    uri = value.byteslice(slash..)
    # NGINX emits the fixed ACME placeholder. Reject raw challenge material
    # from stale or malformed input, even if it looks like a valid path.
    return if uri != ACME && %r{\A/+[.]well-known/+acme-challenge}i.match?(uri)
    filtered = path(uri)
    return +''.b << value if filtered.equal?(uri)
    +''.b << value.byteslice(0, slash) << filtered.to_s
  end
end
