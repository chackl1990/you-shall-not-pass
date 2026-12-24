# frozen_string_literal: true

require 'json'
require_relative 'auth_form'

# The only application protocol on the inherited Public/Management pairs.
# No URL routing, Rack environments, client bodies or caller-supplied user IDs.
module PortalProtocol
  extend self
  WORKERS = Integer(ENV.fetch('YSNP_PORTAL_WORKERS', '8'), 10)
  raise ArgumentError, 'YSNP_PORTAL_WORKERS must be 2–8' unless (2..8).cover?(WORKERS)
  REQUEST_LIMIT = 48 * 1024
  RESPONSE_LIMIT = 256 * 1024
  ACTIONS = {
    'login'=>%w[username remember _form _sealed], 'verify'=>%w[_form _sealed],
    'change'=>%w[username _form _sealed], 'logout'=>[], 'account'=>%w[action],
    'challenge'=>%w[operation _form], 'stream'=>%w[action token]
  }.freeze
  CHALLENGES = %w[/_gate/login /_gate/change /_gate/verify].freeze
  BASE = %w[scope op peer xff real cf session].freeze
  ADDRESS = /\A[0-9A-Fa-f:.]{2,45}\z/
  HEX = /\A[0-9a-f]{64}\z/
  SESSION = /\A[A-Za-z0-9_-]{43}\z/

  def valid?(data)
    return false unless data.is_a?(Hash) && data.values.all? { |v| v.is_a?(String) && v.valid_encoding? }
    scope = data['scope']
    op = data['op']
    return false unless ADDRESS.match?(data['peer'])
    return false if data['xff'] && !/\A[0-9a-fA-F:., \t]{1,2048}\z/.match?(data['xff'])
    return false if data['real'] && !ADDRESS.match?(data['real'])
    return false if data['cf'] && !ADDRESS.match?(data['cf'])
    return false if data['session'] && !SESSION.match?(data['session'])
    extra = data.keys - BASE
    return op == 'global' && extra.empty? && !data['session'] if scope == 'global'
    return false unless /\A(?:hosts|streams):[1-9]\d{0,18}\z/.match?(scope)
    if op == 'redirect'
      return false if data['session']
      return true if extra.empty?
      return scope.start_with?('hosts:') && extra == ['selector'] && /\A[a-f0-9]{64}\.\d{1,9}\z/.match?(data['selector'])
    end
    if op == 'check'
      return false unless scope.start_with?('hosts:') && (extra - %w[selector basic tls]).empty?
      return false unless %w[0 1].include?(data['tls'])
      return false if data['selector'] && !/\A[a-f0-9]{64}\.\d{1,9}\z/.match?(data['selector'])
      return !data['basic'] || (data['tls'] == '1' && /\A[A-Za-z0-9+\/=]{1,2048}\z/.match?(data['basic']))
    end
    return extra.empty? if op == 'asset'
    return false if %w[stream stream_asset].include?(op) && !scope.start_with?('streams:')
    return extra.empty? if op == 'stream_asset'
    return false unless ACTIONS.key?(op) && %w[0 1].include?(data['submit'])
    return false unless HEX.match?(data['csrf'])
    fields = extra - %w[submit csrf]
    return fields.empty? && !%w[challenge logout].include?(op) if data['submit'] == '0'
    return false unless (fields - ACTIONS[op]).empty?
    return false if data['_sealed'] && data['_sealed'].bytesize > AuthForm::LIMIT
    return false unless AuthForm.valid?(op, data.slice(*fields), stream: scope.start_with?('streams:'))
    op != 'challenge' || CHALLENGES.include?(data['operation'])
  end

  def read(io, limit)
    size = io.read(4)&.unpack1('N')
    raise IOError unless size&.between?(1, limit)
    value = io.read(size)
    raise IOError unless value && value.bytesize == size
    # Requests from Public are flat. Only Management's rendering responses
    # contain nested objects, such as headers or recovery codes.
    return JSON.parse(value, max_nesting: 8) if limit == RESPONSE_LIMIT
    data = JSON.parse(value, max_nesting: 1, object_class: AuthForm::UniqueFields, allow_duplicate_key: false,
                      allow_comments: false, allow_invalid_escape: false, allow_control_characters: false)
    raise IOError unless data.is_a?(Hash)
    data
  rescue AuthForm::Invalid
    raise IOError
  end

  def write(io, value, limit)
    bytes = JSON.generate(value)
    raise ArgumentError if bytes.bytesize > limit
    io.write([bytes.bytesize].pack('N'), bytes)
  end
end
