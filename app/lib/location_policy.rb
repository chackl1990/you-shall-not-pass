# frozen_string_literal: true

require 'digest'
require_relative 'store'

# Nginx chooses a prefix after normalizing the URI. Carry that decision to
# the policy check with a server-generated selector. Re-matching the original
# (possibly encoded or rewritten) request URI in Ruby would be ambiguous.
module LocationPolicy
  extend self
  DEFAULTS = {
    'login'=>'none', 'user_list_ids'=>[], 'allow_ids'=>[], 'deny_ids'=>[],
    'logic'=>'and', 'conflict'=>'deny', 'default_rule'=>'allow', 'forward_auth'=>false,
    'bypass_ids'=>[], 'otp_bypass_ids'=>[]
  }.freeze
  REFERENCES = { 'allow_ids'=>'lists', 'deny_ids'=>'lists', 'user_list_ids'=>'user_lists' }.freeze

  def api_policy(row)
    auth = row['has_items']
    networks = !row['clients'].empty?
    { 'api_acl_id'=>row.fetch('id'), 'login'=>auth ? 'basic' : 'none', 'forward_auth'=>!auth || row['pass_auth'],
      'user_list_ids'=>auth ? [row.fetch('list_id')] : [], 'bypass_ids'=>[], 'otp_bypass_ids'=>[],
      'allow_ids'=>Array(row['networks']['allow']), 'deny_ids'=>Array(row['networks']['deny']),
      'default_rule'=>networks ? 'deny' : 'allow', 'conflict'=>'deny',
      'logic'=>auth && networks && row['satisfy_any'] ? 'or' : 'and' }
  end

  def validate!(host, references: true)
    routes = host.fetch('locations', [])
    raise ArgumentError, 'Expected a location array' unless routes.is_a?(Array)
    paths = {}
    routes.each do |route|
      raise ArgumentError, 'Expected a location object' unless route.is_a?(Hash)
      path = route['path']
      raise ArgumentError, 'Invalid location prefix' unless path.is_a?(String) && path.start_with?('/')
      raise ArgumentError, 'Duplicate location prefix' if paths[path]
      raise ArgumentError, 'Reserved location prefix' if path.match?(%r{\A/(?:_gate|_nrg|\.well-known/acme-challenge)(?:/|$)})
      paths[path] = true
      access = policy(route)
      verify_references!(access) if references && access && !access['blocked']
    end
  end

  def policy(route)
    access = route['access']
    if access.nil?
      if %w[npm_access_list_id access_list_id].any? { |key| ![nil, 0, '0'].include?(route[key]) }
        raise ArgumentError, 'Unresolved location access list'
      end
      return
    end
    return access if access == { 'blocked'=>true }
    unless access.is_a?(Hash) && (access.keys - DEFAULTS.keys - %w[api_acl_id]).empty? && %w[none basic].include?(access['login'])
      raise ArgumentError, 'Use an explicit Basic or network policy, or omit access to inherit'
    end
    values = DEFAULTS.merge(access)
    unless %w[and or].include?(values['logic']) && %w[allow deny].include?(values['conflict']) &&
           %w[allow deny].include?(values['default_rule']) && [true, false].include?(values['forward_auth'])
      raise ArgumentError, 'Invalid location access options'
    end
    if values['bypass_ids'] != [] || values['otp_bypass_ids'] != []
      raise ArgumentError, 'Location overrides cannot inherit bypasses'
    end
    if values.key?('api_acl_id') && !(values['api_acl_id'].is_a?(Integer) && values['api_acl_id'].positive?)
      raise ArgumentError, 'Invalid location ACL reference'
    end
    REFERENCES.each_key do |field|
      ids = values[field]
      unless ids.is_a?(Array) && ids.all? { |id| id.is_a?(Integer) && id.positive? }
        raise ArgumentError, "Invalid location #{field}"
      end
    end
    if (values['login'] == 'basic') != !values['user_list_ids'].empty?
      raise ArgumentError, 'Specify at least one user list for Basic and none for network-only access'
    end
    values
  end

  def verify_references!(access)
    if access['api_acl_id']
      row = Store.get('api_acls', access['api_acl_id'])
      unless row && row['clients'].is_a?(Array) && row['networks'].is_a?(Hash) && api_policy(row) == access
        raise ArgumentError, 'Location policy no longer matches its ACL'
      end
    end
    REFERENCES.each do |field, kind|
      access[field].each { |id| verify_list!(kind, id, []) }
    end
  end

  def verify_list!(kind, id, parents)
    raise ArgumentError, 'Invalid nested list' unless id.is_a?(Integer) && id.positive? &&
      !parents.include?(id) && parents.size <= 32
    list = Store.get(kind, id)
    valid = kind == 'lists' ? %w[ip network dns mixed feed combined country] : %w[local ldap]
    unless list && list['enabled'] == true && valid.include?(list['type'])
      raise ArgumentError, "Unresolved or disabled location #{kind} reference"
    end
    return unless list['type'] == 'combined'
    raise ArgumentError, 'Invalid combined list' unless list['list_ids'].is_a?(Array)
    list['list_ids'].each { |child| verify_list!(kind, child, parents + [id]) }
  end

  # Prefix indexes are one-based. Zero is reserved for the implicit root.
  # Include the full host in the revision so an old worker cannot choose a
  # newly public rule or forward credentials to a superseded backend.
  def revision(host)
    Digest::SHA256.hexdigest(JSON.generate(host))
  end

  def selector(host, index)
    "#{revision(host)}.#{index}"
  end

  def resolve(host, token)
    return if host['migration_blocked']
    routes = host.fetch('locations', [])
    return unless routes.is_a?(Array)
    return host if routes.empty? && token.to_s.empty? && host['type'] != 'management'
    match = /\A([0-9a-f]{64})\.(0|[1-9]\d{0,8})\z/.match(token.to_s)
    unless match && match[1] == revision(host)
      yield :stale_selector if block_given?
      return
    end
    return host if host['type'] == 'management' && routes.empty? && match[2] == '0'
    return unless host['type'] == 'proxy'
    index = Integer(match[2], 10)
    if index.zero?
      return if routes.any? { |route| route['path'] == '/' }
      return host
    end
    route = routes[index - 1]
    return unless route.is_a?(Hash)
    access = policy(route)
    return host unless access
    return if access['blocked']

    verify_references!(access)
    # The host still owns its locks, Cloudflare requirement and log scope.
    # A separate ACL replaces credentials, network permissions and exceptions.
    host.merge(access).merge('bypass_ids'=>[], 'otp_bypass_ids'=>[], 'totp_keys'=>[])
  rescue ArgumentError, TypeError, KeyError, JSON::ParserError
    nil
  end
end
