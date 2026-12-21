# frozen_string_literal: true

require 'time'
require_relative 'gate'

# API credentials are never interchangeable with browser sessions. Challenges
# are single-use, IP-bound and expire without granting any resource access.
module ApiTokens
  extend self

  def table
    Store.db.create_table?(:api_tokens) do
      String :verifier, primary_key: true
      Integer :uid, index: true
      String :fp, null: false
      String :kind, null: false
      String :ip
      Integer :expires, index: true
    end
    Store.db[:api_tokens]
  end

  def issue(user, challenge_ip: nil)
    now = Time.now.to_i
    token = SecureRandom.urlsafe_base64(32)
    expires = now + (challenge_ip ? 120 : 3600)
    tokens = table
    tokens.where { expires <= now }.delete
    tokens.insert(verifier: Identity.digest(token), uid: user['id'], ip: challenge_ip,
                  fp: Identity.fingerprint('admin', {}, user), expires: expires,
                  kind: challenge_ip ? 'challenge' : 'admin')
    return {requires_2fa: true, challenge_token: token} if challenge_ip
    {token: token, expires: Time.at(expires).utc.iso8601}
  end

  def lookup(token, challenge_ip: nil)
    return unless token.is_a?(String) && token.bytesize == 43
    dataset = table.where(verifier: Identity.digest(token), kind: challenge_ip ? 'challenge' : 'admin',
                          ip: challenge_ip)
    row = dataset.first
    return unless row && row[:expires] > Time.now.to_i
    return if challenge_ip && dataset.delete.zero?
    user = Store.get('users', row[:uid])
    return unless Identity.manager?(user) && !user['force_change']
    user if Identity.same?(row[:fp], Identity.fingerprint('admin', {}, user))
  end
end

module ApiRoutes
  NPM_TYPES = {'proxy-hosts'=>'proxy', 'redirection-hosts'=>'redirect', 'dead-hosts'=>'dead',
               'streams'=>'stream'}.freeze
  COMMON = {'domain_names'=>'domains', 'certificate_id'=>'certificate_id', 'ssl_forced'=>'force_ssl',
            'hsts_enabled'=>'hsts', 'hsts_subdomains'=>'hsts_subdomains', 'http2_support'=>'http2',
            'block_exploits'=>'block_exploits', 'enabled'=>'enabled'}.freeze
  LOCATION = {'forward_host'=>'target', 'forward_port'=>'port', 'forward_scheme'=>'scheme'}.freeze
  NPM_MAP = {
    'proxy'=>COMMON.merge(LOCATION).merge('allow_websocket_upgrade'=>'websockets','caching_enabled'=>'cache'),
    'redirect'=>COMMON.merge('forward_http_code'=>'redirect_code','preserve_path'=>'preserve_path'),
    'dead'=>COMMON,
    'stream'=>{'incoming_port'=>'incoming_port','forwarding_host'=>'target','forwarding_port'=>'port',
               'tcp_forwarding'=>'tcp','udp_forwarding'=>'udp','certificate_id'=>'certificate_id','enabled'=>'enabled'}
  }.freeze
  TEXT = %w[name type scheme target redirect_url auth_domain login default_rule conflict logic path].freeze
  NUMBERS = %w[port incoming_port timeout redirect_code certificate_id].freeze
  FLAGS = %w[enabled tcp udp stream_tls websockets cache block_exploits forward_auth force_ssl http2 hsts
             hsts_subdomains preserve_path cloudflare_only].freeze
  IDS = %w[allow_ids deny_ids bypass_ids user_ids group_ids totp_user_ids manager_ids].freeze
  PUBLIC_FIELDS = (TEXT + NUMBERS + FLAGS + IDS + %w[domains locations]).freeze

  def api_routes
    path = @req.path_info.delete_suffix('/')
    return api_error(404) if ENV['NPM_API'] == '0' && !path.start_with?('/api/v1/')
    if @req.post? && %w[/api/tokens /api/tokens/2fa /api/v1/tokens /api/v1/tokens/2fa].include?(path)
      return api_login(path.end_with?('/2fa'))
    end
    @bearer = @req.get_header('HTTP_AUTHORIZATION').to_s[/\ABearer ([a-zA-Z0-9_-]{43})\z/i, 1]
    @actor = ApiTokens.lookup(@bearer)
    return api_error(401) unless @actor
    if @req.delete? && %w[/api/tokens /api/v1/tokens].include?(path)
      ApiTokens.table.where(verifier: Identity.digest(@bearer)).delete
      return json(true)
    end
    if @req.get?
      case path
      when '/api/reports/hosts', '/api/v1/reports/hosts'
        counts = api_visible('hosts').map { |r| r['type'] }.tally
        return json({proxy: counts.fetch('proxy', 0), redirection: counts.fetch('redirect', 0),
                     dead: counts.fetch('dead', 0), stream: api_visible('streams').size})
      when '/api/users/me', '/api/v1/users/me'
        return json(@actor.slice('id', 'name', 'username', 'email', 'admin'))
      end
      if (ref = %r{\A/api/(nginx/certificates|users|audit-log|v1/certificates|v1/users|v1/audit)(?:/([1-9]\d{0,16}))?\z}.match(path))
        return api_index(ref[1], ref[2]&.to_i)
      end
    end
    if (ref = %r{\A/api/v1/(lists|groups)(?:/([1-9]\d{0,16}))?\z}.match(path))
      return api_collection(ref[1], ref[2]&.to_i)
    end
    match = %r{\A/api/(nginx|v1)/([a-z-]+)(?:/([1-9]\d{0,16})(?:/(enable|disable))?)?\z}.match(path)
    return api_error(404) unless match
    _, profile, collection, id, action = match.to_a
    native = profile == 'v1'
    type = NPM_TYPES[collection] unless native
    return api_error(404) unless native ? %w[hosts streams].include?(collection) : type
    api_resources(collection == 'streams' ? 'streams' : 'hosts', type, id&.to_i, action)
  rescue Management::Forbidden
    api_error(403)
  rescue ArgumentError, KeyError, TypeError, JSON::ParserError
    api_error(422)
  rescue Sequel::DatabaseError => e
    case e.wrapped_exception
    when Management::Forbidden then api_error(403)
    when ArgumentError then api_error(422)
    else raise
    end
  end

  def api_error(status)
    text = {401=>'Authentication required',403=>'Access denied',404=>'Unknown endpoint or resource',
            405=>'Unsupported method',422=>'Invalid request, unsupported field or unsafe configuration'}
    json({error: {code: status, message: text.fetch(status)}}, status)
  end

  def api_payload
    raise ArgumentError unless @req.media_type == 'application/json'
    input = @req.body.read(1_048_577)
    raise ArgumentError unless input && input.bytesize <= 1_048_576
    object = JSON.parse(input)
    raise ArgumentError unless object.is_a?(Hash)
    object
  end

  def api_login(second_factor)
    body = api_payload
    unless Access.lock('admin', @ip) == :soft
      if second_factor
        user = ApiTokens.lookup(body['challenge_token'], challenge_ip: @ip)
        user = nil unless user && user['totp_secret'] &&
                          Identity.accept_code(Store.decrypt(user['totp_secret']), body['code'])
      else
        raise ArgumentError unless [nil, 'user'].include?(body['scope'])
        user = Identity.password_user('admin', {}, body['identity'], body['secret'])
        user = nil if user && user['force_change']
        if user && Identity.totp_required?('admin', {}, user)
          return json(ApiTokens.issue(user, challenge_ip: @ip)) if user['totp_secret']
          user = nil
        end
      end
    end
    return json(ApiTokens.issue(user)) if Access.attempt('admin', @ip, !!user)
    login_delay
    api_error(401)
  end

  def api_visible(kind)
    Store.all(kind).select { |row| Management.permitted?(@actor, kind, row) }
  end

  def api_index(endpoint, id)
    return api_error(403) unless @actor['admin']
    kind = endpoint.split('/').last.delete_suffix('-log')
    data = if id
             [Store.get(kind, id)].compact
           elsif kind == 'audit'
             Store.recent(kind, 100)
           else
             Store.all(kind)
           end
    return api_error(404) if id && data.empty?
    rows = data.map do |r|
      case endpoint
      when 'nginx/certificates'
        {'id'=>r['id'], 'nice_name'=>r['name'], 'domain_names'=>r['domains'],
         'provider'=>r['type'] == 'acme' ? 'letsencrypt' : 'other'}
      when 'v1/certificates' then r.slice('id','name','domains','type','status','expires_at')
      when 'users'
        r.slice('id','name','email').merge('is_disabled'=>!r['enabled'], 'roles'=>r['admin'] ? ['admin'] : [])
      when 'v1/users' then r.slice('id','name','enabled','username','admin')
      when 'audit-log'
        r.slice('id','action').merge('object_type'=>r['scope'].to_s.split(':').first,
                                    'object_id'=>r['scope'].to_s.split(':').last.to_i,
                                    'created_on'=>Time.at(r['at']).utc.iso8601)
      when 'v1/audit' then r.slice('id','at','scope','actor','action')
      end
    end
    json(id ? rows.first : rows)
  end

  def api_collection(kind, id)
    return api_error(403) unless @actor['admin']
    current = Store.get(kind,id) if id
    return api_error(404) if id && !current
    keys = kind == 'groups' ? %w[name user_ids] : %w[name type enabled entries list_ids format interval column]
    view = ->(row) { row.slice('id', *keys) }
    return json(id ? view.call(current) : Store.all(kind).map(&view)) if @req.get?
    if @req.delete? && id
      Management.delete(kind, id, @actor)
      return json(true)
    end
    return api_error(405) unless id ? @req.put? : @req.post?
    input = api_payload
    raise ArgumentError unless (input.keys - (keys + (kind == 'lists' ? ['url'] : []))).empty?
    input.each do |key, val|
      ok = case key
           when 'list_ids', 'user_ids' then val.is_a?(Array) && val.all? { |i| i.is_a?(Integer) && i.positive? }
           when 'entries' then val.is_a?(Array) && val.all? { |item| item.is_a?(String) }
           when 'interval', 'column' then val.is_a?(Integer) && val >= 0
           when 'enabled' then val == true || val == false
           else val.is_a?(String)
           end
      raise ArgumentError unless ok
    end
    raise ArgumentError if input.fetch('name', current&.dig('name')).to_s.strip.empty?
    input['id'] = id if id
    saved = Management.save(kind, input, @actor)
    json(view.call(saved), id ? 200 : 201)
  end

  def api_resources(kind, type, id, action)
    if id
      current = Store.get(kind,id)
      return api_error(404) unless current && Management.permitted?(@actor, kind, current)
      return api_error(404) if kind == 'hosts' && type && current['type'] != type
    end
    if action
      return api_error(405) unless @req.post?
      Management.save(kind, {'id'=>id, 'enabled'=>action == 'enable'}, @actor)
      return json(true)
    end
    if @req.get?
      return json(api_present(current, type)) if id
      rows = api_visible(kind)
      rows.select! { |r| r['type'] == type } if type && kind == 'hosts'
      return json(rows.map { |r| api_present(r, type) })
    end
    if @req.delete? && id
      Management.delete(kind, id, @actor)
      return json(true)
    end
    return api_error(405) unless id ? @req.put? : @req.post?
    input = api_payload
    attrs = type ? npm_attributes(input, type, current) : input
    api_validate!(attrs,kind)
    if type && current && attrs.key?('locations') && Array(current['locations']).any? { |l| !l['advanced'].to_s.empty? }
      raise ArgumentError, 'Use the GUI to update custom snippets'
    end
    if id
      attrs['id'] = id
    else
      attrs['name'] ||= attrs['domains']&.first || "Stream #{attrs['incoming_port']}"
      attrs['enabled'] = !type.nil? unless attrs.key?('enabled')
      attrs['login'] ||= 'none'
      attrs['forward_auth'] = true if type == 'proxy'
    end
    saved = Management.save(kind, attrs, @actor)
    json(api_present(saved, type), id ? 200 : 201)
  end

  def api_validate!(attrs, kind)
    raise ArgumentError unless (attrs.keys - PUBLIC_FIELDS).empty?
    attrs.each do |key, value|
      valid = case key
              when *TEXT then value.is_a?(String) && value.bytesize <= 2048
              when *NUMBERS then (key == 'certificate_id' && value.nil?) || value.is_a?(Integer)
              when *FLAGS then value == true || value == false
              when *IDS then value.is_a?(Array) && value.all? { |i| i.is_a?(Integer) && i.positive? }
              when 'domains' then value.is_a?(Array) && value.all? { |d| d.is_a?(String) }
              when 'locations'
                kind == 'hosts' && @actor['admin'] && value.is_a?(Array) && value.all? do |l|
                  l.is_a?(Hash) && l.keys.sort == %w[path port scheme target] && l['port'].is_a?(Integer) &&
                    %w[path scheme target].all? { |k| l[k].is_a?(String) }
                end
              end
      raise ArgumentError unless valid
    end
  end

  def npm_attributes(input, type, current)
    attrs = {}
    mapping = NPM_MAP.fetch(type)
    input.each do |key, value|
      case key
      when 'meta' then raise ArgumentError unless value == {}
      when 'advanced_config' then raise ArgumentError unless value == ''
      when 'trust_forwarded_proto' then raise ArgumentError unless value == false
      when 'access_list_id' then raise ArgumentError unless value == 0
      when 'forward_scheme', 'forward_domain_name'
        if type == 'redirect'
          next
        else
          attrs[mapping.fetch(key)] = value
        end
      when 'locations'
        raise ArgumentError unless value.is_a?(Array) && type == 'proxy'
        attrs[key] = value.map do |location|
          raise ArgumentError unless location.is_a?(Hash)
          bad = location.keys - LOCATION.keys - %w[path advanced_config]
          raise ArgumentError unless bad.empty? && location.fetch('advanced_config', '') == ''
          location.except('advanced_config').transform_keys(LOCATION)
        end
      else
        attrs[mapping.fetch(key)] = key == 'certificate_id' && value == 0 ? nil : value
      end
    end
    if type == 'redirect'
      old_scheme, old_dest = current&.dig('redirect_url').to_s.split('://', 2)
      scheme = input.fetch('forward_scheme', old_scheme || 'auto')
      dest = input.fetch('forward_domain_name', old_dest)
      raise ArgumentError unless %w[auto http https $scheme].include?(scheme) && dest.is_a?(String)
      attrs['redirect_url'] = "#{scheme == 'auto' ? '$scheme' : scheme}://#{dest}"
    end
    if type == 'stream'
      merged = (current || {}).merge(attrs)
      attrs['stream_tls'] = !!(merged['tcp'] && merged['certificate_id'])
    else
      attrs['type'] = type
    end
    attrs
  end

  def api_present(record, type)
    row = record.slice('id', *PUBLIC_FIELDS)
    if row['locations']
      row['locations'] = row['locations'].map { |l| l.slice('scheme','target','path','port') }
    end
    return row unless type
    output = {'id'=>row['id'], 'meta'=>{}}
    NPM_MAP.fetch(type).each { |key, field| output[key] = row[field] if row.key?(field) }
    output['certificate_id'] ||= 0
    if type == 'proxy'
      output['locations'] = Array(row['locations']).map { |l| l.transform_keys(LOCATION.invert) }
    elsif type == 'redirect'
      scheme, dest = row['redirect_url'].to_s.split('://', 2)
      output.merge!('forward_scheme'=>scheme == '$scheme' ? 'auto' : scheme, 'forward_domain_name'=>dest)
    end
    output
  end
end
