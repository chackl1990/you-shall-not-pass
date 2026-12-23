# frozen_string_literal: true

require 'json'

# The sign-in forms are flat, URL-encoded and bounded on both listeners.
# Parse them before Rack can merge query parameters or collapse repetitions.
module AuthForm
  extend self
  LIMIT = 32_768
  class Invalid < ArgumentError; end

  def parse(body, type)
    raise Invalid unless type.to_s.partition(';').first.strip.downcase == 'application/x-www-form-urlencoded'
    raise Invalid if body.bytesize > LIMIT
    parts = body.b.split('&', 12)
    raise Invalid if parts.size >= 12
    params = {}
    parts.each do |part|
      key, value = part.split('=', 2)
      raise Invalid unless value && !params.key?(key) && key.match?(/\A[a-z_]{1,32}\z/)
      raise Invalid if value.match?(/%(?![a-fA-F0-9]{2})/)
      decoded = value.tr('+',' ').gsub(/%([a-fA-F0-9]{2})/) { [$1].pack('H2') }.force_encoding('UTF-8')
      raise Invalid unless decoded.valid_encoding? && !decoded.match?(/[\x00-\x1f\x7f]/)
      params[key] = decoded
    end
    params
  end

  # Older versions of the JSON gem ignore allow_duplicate_key.
  class UniqueFields < Hash
    def []=(name, value)
      raise Invalid if key?(name)
      super
    end
  end

  def object(raw)
    data = JSON.parse(raw, object_class: UniqueFields, allow_duplicate_key: false, max_nesting: 1)
    raise Invalid unless data.is_a?(Hash) && data.values.all? { |v| v.is_a?(String) && v.valid_encoding? }
    data.to_h
  rescue JSON::ParserError
    raise Invalid
  end

  def envelope(raw)
    data = object(raw)
    raise Invalid unless exact?(data, %w[id key iv data]) && /\A[0-9a-f]{64}\z/.match?(data['id'])
    data
  end

  def exact?(params, names)
    params.size == names.size && names.all? { |key| !params[key].to_s.empty? }
  end

  def valid?(operation, params, admin: false, stream: false)
    if params.key?('remember')
      return false if stream || params['remember'] != '1' || !%w[login setup].include?(operation)
      return false unless params.key?('username')
      params = params.except('remember')
    end
    return false if params['username'] && params['username'].bytesize > 512
    case operation
    when 'setup'
      return false if params.key?('totp') && params['totp'] != '1'
      admin && exact?(params.except('totp'), %w[username timezone _sealed])
    when 'login'
      exact?(params, %w[username _sealed]) || (!admin && exact?(params, %w[_sealed]))
    when 'change'
      exact?(params, %w[_sealed]) || (!admin && exact?(params, %w[username _sealed]))
    when 'verify' then exact?(params, %w[_sealed])
    when 'challenge' then exact?(params, %w[operation])
    when 'logout' then params.empty?
    when 'account' then params == {'action'=>'signout'} || (admin && exact?(params, %w[_sealed]))
    when 'stream'
      stream && (params == {'action'=>'confirm'} ||
        (exact?(params, %w[action token]) && %w[start pulse stop].include?(params['action']) &&
         /\A[0-9a-f]{64}\z/.match?(params['token'])))
    else false
    end
  end

  # Only the fields on the current form may be sent inside the sealed data.
  SECRETS = {
    setup: %w[token password confirm], password: %w[password],
    change: %w[password new_password confirm], otp: %w[code], verify: %w[code]
  }.freeze

  def validate_secrets!(stage, fields)
    raise Invalid unless exact?(fields, SECRETS.fetch(stage))
    raise Invalid unless fields.values.all? { |v| v.bytesize <= 512 && !v.match?(/[\x00\r\n]/) }
    if (code = fields['code'])
      return if code.match?(/\A[0-9]{6}\z/)
      raise Invalid unless stage == :verify && code.match?(/\A(?:[a-f0-9]{32}|[a-f0-9]{8}(?:-[a-f0-9]{8}){3})\z/i)
    end
  end
end
