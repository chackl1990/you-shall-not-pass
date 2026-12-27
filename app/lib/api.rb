# frozen_string_literal: true

require 'time'
require_relative 'gate'
require_relative 'api_users'
require_relative 'api_operations'
require_relative 'api_certificates'
require_relative 'api_access_lists'

# API credentials are never interchangeable with browser sessions. Challenges
# are single-use, IP-bound and expire without granting any resource access.
module ApiTokens
  extend self

  def table
    db = Store.db
    return @token_table if @token_db.equal?(db)
    db.create_table?(:api_tokens) do
      String :verifier, primary_key: true
      Integer :uid, index: true
      String :fp, null: false
      String :kind, null: false
      String :ip
      Integer :expires, index: true
      Integer :absolute_expires
      Integer :confirmed_until
    end
    unless Store.db.schema(:api_tokens).any? { |name,_| name == :absolute_expires }
      Store.db.alter_table(:api_tokens) { add_column :absolute_expires, Integer }
    end
    unless db.schema(:api_tokens).any? { |name,_| name == :confirmed_until }
      db.alter_table(:api_tokens) { add_column :confirmed_until, Integer }
    end
    @token_table = db[:api_tokens]
    @token_db = db
    @token_table
  end

  def issue(user, challenge_ip: nil, absolute_expires: nil, confirmed_until: nil)
    now = Time.now.to_i
    token = SecureRandom.urlsafe_base64(32)
    confirmed_until ||= now + Identity::CONFIRM_WINDOW unless absolute_expires || challenge_ip
    absolute_expires ||= now + Store.settings.fetch('api_token_days', 7).to_i.clamp(1, 30) * Identity::DAY
    expires = [now + (challenge_ip ? 120 : 3600), absolute_expires].min
    tokens = table
    tokens.where { expires <= now }.delete
    tokens.insert(verifier: Identity.digest(token), uid: user['id'], ip: challenge_ip,
                  fp: Identity.fingerprint('admin', {}, user), expires: expires, absolute_expires: absolute_expires, confirmed_until: confirmed_until,
                  kind: challenge_ip ? 'challenge' : 'admin')
    return {requires_2fa: true, challenge_token: token} if challenge_ip
    {token: token, expires: Time.at(expires).utc.iso8601}
  end

  def rotate(token)
    Store.db.transaction(mode: :immediate) do
      actor = lookup(token)
      row = table[verifier: Identity.digest(token)]
      next unless actor && row && table.where(verifier: Identity.digest(token)).delete == 1
      issue(actor, absolute_expires: row[:absolute_expires] || row[:expires], confirmed_until: row[:confirmed_until])
    end
  end

  # A preview can only read the target manager's assigned resources. Keep a
  # verifier for the parent authorization, never its clear bearer credential.
  def start_preview(bearer, ip, actor, target)
    Store.db.transaction(mode: :immediate) do
      raise Management::Forbidden unless actor['admin'] && lookup(bearer) == actor
      raise Management::Forbidden unless Store.get('users',target['id']) == target && manager_target?(target)
      parent = table[verifier:Identity.digest(bearer)]
      expires = [Time.now.to_i + 300, parent[:expires]].min
      proof = JSON.generate([parent[:verifier],Identity.fingerprint('admin',{},target)])
      token = SecureRandom.urlsafe_base64(32)
      table.insert(verifier:Identity.digest(token), kind:'preview', uid:target['id'], ip:ip,
                   expires:expires, fp:proof)
      Management.audit(actor,'Started read-only manager preview',"users:#{target['id']}")
      {token:token, expires:Time.at(expires).utc.iso8601, read_only:true}
    end
  end

  def manager_target?(target)
    ENV['GATE_MANAGER_PREVIEW'] == '1' && Identity.manager?(target) && !target['admin'] && !target['force_change']
  end

  def preview(token, ip)
    return unless token && ENV['GATE_MANAGER_PREVIEW'] == '1'
    row = table[verifier:Identity.digest(token), kind:'preview', ip:ip]
    return unless row && row[:expires] > Time.now.to_i
    parent_id, target_fp = JSON.parse(row[:fp])
    parent = table[verifier:parent_id, kind:'admin']
    return unless parent && parent[:expires] > Time.now.to_i
    actor = Store.get('users',parent[:uid])
    return unless actor && actor['enabled'] && actor['admin'] && !actor['force_change']
    return unless Identity.same?(parent[:fp], Identity.fingerprint('admin',{},actor))
    target = Store.get('users',row[:uid])
    target if manager_target?(target) && Identity.same?(target_fp, Identity.fingerprint('admin',{},target))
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
  TEXT = %w[connection_mode error_page_mode offline_action offline_scheme offline_target maintenance_action maintenance_scheme maintenance_target name type scheme upstream_http_version upstream_tls_name target redirect_url auth_domain login default_rule conflict logic path].freeze
  NUMBERS = %w[offline_port maintenance_port port acme_port incoming_port timeout connection_limit client_connection_limit redirect_code certificate_id].freeze
  FLAGS = %w[upstream_verify maintenance_enabled enabled proxy_redirect proxy_buffering acme_passthrough tcp udp stream_tls websockets cache block_exploits forward_auth force_ssl http2 http3 hsts
             hsts_subdomains preserve_path cloudflare_only].freeze
  IDS = %w[allow_ids deny_ids bypass_ids otp_bypass_ids user_list_ids manager_ids].freeze
  PUBLIC_FIELDS = (TEXT + NUMBERS + FLAGS + IDS + %w[domains locations offline_html maintenance_html error_html upstream_ca_pem]).freeze

  PREVIEW_READS = %r{\A/api/(?:(?:v1/)?(?:users/me|reports/hosts)|logs/(?:sources|tail)|(?:v1/(?:hosts|streams)|nginx/(?:proxy-hosts|redirection-hosts|dead-hosts|streams))(?:/[1-9]\d{0,16})?)\z}

  def api_routes
    path = @req.path_info.delete_suffix('/')
    return api_error(404) if ENV['NPM_API'] == '0' && !path.start_with?('/api/v1/')
    @bearer = @req.get_header('HTTP_AUTHORIZATION').to_s[/\ABearer ([a-zA-Z0-9_-]{43})\z/i, 1]
    @actor = ApiTokens.lookup(@bearer)
    if !@actor && (preview = ApiTokens.preview(@bearer,@ip))
      return api_error(403) unless @req.get? && PREVIEW_READS.match?(path)
      @actor = preview
    end
    if @req.post? && %w[/api/tokens /api/tokens/2fa /api/v1/tokens /api/v1/tokens/2fa].include?(path)
      return api_login(path.end_with?('/2fa'))
    end
    return api_error(401) unless @actor
    if @req.get? && %w[/api/tokens /api/v1/tokens].include?(path)
      return api_error(403) if Access.lock('admin', @ip) == :soft
      refreshed = ApiTokens.rotate(@bearer)
      return refreshed ? json(refreshed) : api_error(401)
    end
    if @req.delete? && %w[/api/tokens /api/v1/tokens].include?(path)
      ApiTokens.table.where(verifier: Identity.digest(@bearer)).delete
      return json(true)
    end
    if (match = %r{\A/api/users(?:/(me|[1-9]\d{0,16})(?:/(auth|permissions|login|2fa(?:/enable|/backup-codes)?))?)?\z}.match(path))
      return api_users(*match.captures)
    end
    if (match = %r{\A/api/(?:nginx|v1)/certificates(?:/([1-9]\d{0,16}|validate|test-http|dns-providers)(?:/(renew|download|upload|revoke))?)?\z}.match(path))
      return api_certificates(*match.captures, native: path.start_with?('/api/v1/'))
    end
    if (match = %r{\A/api/nginx/access-lists(?:/([1-9]\d{0,16}))?\z}.match(path))
      return api_access_lists(match[1]&.to_i)
    end
    if %w[/api /api/schema /api/version/check /api/settings /api/settings/default-site /api/logs/sources /api/logs/tail].include?(path)
      return api_operations(path)
    end
    if @req.get?
      case path
      when '/api/reports/hosts', '/api/v1/reports/hosts'
        counts = api_visible('hosts').map { |r| r['type'] }.tally
        return json({proxy: counts.fetch('proxy', 0), redirection: counts.fetch('redirect', 0),
                     dead: counts.fetch('dead', 0), stream: api_visible('streams').size})
      when '/api/v1/users/me'
        return json(@actor.slice('id', 'name', 'username', 'email', 'admin'))
      end
      if (ref = %r{\A/api/(audit-log|v1/users|v1/user_lists|v1/audit)(?:/([1-9]\d{0,16}))?\z}.match(path))
        return api_index(ref[1], ref[2]&.to_i)
      end
    end
    if (ref = %r{\A/api/v1/(lists)(?:/([1-9]\d{0,16}))?\z}.match(path))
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
    text = {503=>'HTTP-01 test already running',401=>'Authentication required',403=>'Access denied',404=>'Unknown endpoint or resource',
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

  def api_recent_confirmation?
    return false unless Identity.manager?(@actor)
    row = ApiTokens.table[verifier:Identity.digest(@bearer), kind:'admin']
    return true if Identity.recently_confirmed?(row)
    return false unless @req.get_header('HTTP_X_CONFIRM_PASSWORD')
    api_confirm_actor?
  end

  def api_confirm_admin?
    @actor['admin'] && api_confirm_actor?
  end

  def api_confirm_actor?
    return false if login_wait || auth_budget(@actor['username'], 'confirmation')
    return false unless Identity.manager?(@actor) && Access.lock('admin', @ip) != :soft
    row = ApiTokens.table[verifier:Identity.digest(@bearer), kind:'admin']
    return false unless row
    password = @req.get_header('HTTP_X_CONFIRM_PASSWORD')
    verified = limited_auth(false) do
      if Identity.recently_confirmed?(row)
        Identity.matches?(@actor['password_hash'], password)
      else
        Identity.confirm_credentials?(@actor, password, @req.get_header('HTTP_X_CONFIRM_CODE'))
      end
    end
    accepted = Access.attempt('admin', @ip, verified)
    if accepted && !Identity.recently_confirmed?(row)
      ApiTokens.table.where(verifier:row[:verifier]).update(confirmed_until:Time.now.to_i + Identity::CONFIRM_WINDOW)
    elsif !accepted
      auth_budget(@actor['username'], 'confirmation', failed:true)
      login_delay
    end
    accepted
  end

  def api_fields!(input, keys)
    raise ArgumentError unless input.is_a?(Hash) && (input.keys - keys).empty?
    input
  end

  def api_boolean!(value)
    raise ArgumentError unless value == true || value == false
    value
  end

  def api_filter(rows, *keys)
    query = @req.GET.fetch('query', '')
    raise ArgumentError unless query.is_a?(String) && query.bytesize <= 512
    return rows if query.empty?
    rows.select { |row| row.values_at(*keys).flatten.any? { |str| str.to_s.downcase.include?(query.downcase) } }
  end

  def api_login(second_factor)
    wait = login_wait
    return retry_login(wait) if wait
    body = api_payload
    stage = second_factor ? 'otp' : 'password'
    name = second_factor ? nil : body['identity']
    wait = auth_budget(name, stage)
    return retry_login(wait) if wait
    unless Access.lock('admin', @ip) == :soft
      if second_factor
        user = ApiTokens.lookup(body['challenge_token'], challenge_ip: @ip)
        name = user&.dig('username')
        wait = auth_budget(name, stage)
        return retry_login(wait) if wait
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
    if Access.attempt('admin', @ip, !!user)
      form_limits.remember_success('admin', @ip, user['username'])
      return json(ApiTokens.issue(user))
    end
    auth_budget(name, stage, failed: true)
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
      when 'v1/user_lists' then r.slice('id','name','enabled','type')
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
    keys = %w[name type enabled entries list_ids format interval column]
    view = ->(row) { row.slice('id', *keys) }
    return json(id ? view.call(current) : Store.all(kind).map(&view)) if @req.get?
    return api_error(403) unless api_recent_confirmation?
    if id && Store.all('api_acls').any? { |acl| acl.fetch('networks',{}).value?(id) }
      return api_error(422)
    end
    if @req.delete? && id
      Management.delete(kind, id, @actor)
      return json(true)
    end
    return api_error(405) unless id ? @req.put? : @req.post?
    input = api_payload
    raise ArgumentError unless (input.keys - (keys + ['url'])).empty?
    input.each do |key, val|
      ok = case key
           when 'list_ids' then val.is_a?(Array) && val.all? { |i| i.is_a?(Integer) && i.positive? }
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
      return api_error(403) unless api_recent_confirmation?
      Management.save(kind, {'id'=>id, 'enabled'=>action == 'enable'}, @actor)
      return json(true)
    end
    if @req.get?
      return json(api_present(current, type)) if id
      rows = api_visible(kind)
      rows.select! { |r| r['type'] == type } if type && kind == 'hosts'
      rows = api_filter(rows, 'name', 'domains', 'target', 'incoming_port')
      return json(rows.map { |r| api_present(r, type) })
    end
    if @req.delete? && id
      return api_error(403) unless api_recent_confirmation?
      Management.delete(kind, id, @actor)
      return json(true)
    end
    return api_error(405) unless id ? @req.put? : @req.post?
    input = api_payload
    acl_id = type == 'proxy' ? input.delete('access_list_id') { 0 } : 0
    raise ArgumentError unless acl_id.is_a?(Integer) && acl_id >= 0
    location_acls = {}
    if type == 'proxy' && input['locations'].is_a?(Array)
      input['locations'].each_with_index do |location, index|
        raise ArgumentError unless location.is_a?(Hash)
        list_id = location.delete('access_list_id') { 0 }
        raise ArgumentError unless list_id.is_a?(Integer) && list_id >= 0
        location_acls[index] = list_id if list_id.positive?
      end
    end
    attrs = type ? npm_attributes(input, type, current) : input
    api_validate!(attrs,kind)
    if attrs.keys.intersect?(Proxy::AVAILABILITY_FIELDS)
      raise ArgumentError unless kind == 'hosts' && attrs.fetch('type', current&.dig('type')) == 'proxy'
    end
    if attrs.keys.intersect?(Proxy::ERROR_PAGE_FIELDS)
      raise ArgumentError unless kind == 'hosts' && %w[proxy redirect dead].include?(attrs.fetch('type', current&.dig('type')))
    end
    raise ArgumentError if attrs.key?('connection_mode') && kind != 'streams'
    if attrs.key?('upstream_http_version')
      raise ArgumentError unless kind == 'hosts' && attrs.fetch('type', current&.dig('type')) == 'proxy'
      # For a new proxy, do not add a conflicting WebSocket default.
      attrs['websockets'] = false unless id || attrs.key?('websockets') || attrs['upstream_http_version'] == '1.1'
    end
    if current && attrs.key?('locations') && Array(current['locations']).any? { |l| !l['advanced'].to_s.empty? || l['access'] }
      raise ArgumentError, 'Use the GUI to update custom snippets'
    end
    if id
      attrs['id'] = id
    else
      attrs['name'] ||= attrs['domains']&.first || "Stream #{attrs['incoming_port']}"
      attrs['enabled'] = !type.nil? unless attrs.key?('enabled')
      attrs['login'] ||= 'none'
      attrs['connection_mode'] ||= 'restricted' if !type && kind == 'streams'
      attrs['forward_auth'] = true if type == 'proxy'
      if !type && kind == 'hosts'
        attrs = Proxy.new_host(websockets: attrs.fetch('websockets', true)).merge(attrs)
        attrs['certificate_id'] ||= Certificates.preferred(attrs['domains'])
      end
    end
    if current && current['api_acl_id']
      policy_fields = LocationPolicy::DEFAULTS.keys + ['type']
      attrs['api_acl_id'] = nil if attrs.slice(*policy_fields).any? { |key,value| current[key] != value }
    end
    if acl_id.positive? || !location_acls.empty? || Management.sensitive_resource_change?(current, attrs)
      return api_error(403) unless api_recent_confirmation?
    end
    saved = Store.db.transaction(mode: :immediate) do
      raise ArgumentError if id && Store.get(kind,id) != current
      attrs.merge!(api_assigned_policy(acl_id)) if acl_id.positive?
      location_acls.each { |i,list| attrs['locations'][i]['access'] = api_assigned_policy(list) }
      Management.save(kind, attrs, @actor)
    end
    json(api_present(saved, type), id ? 200 : 201)
  end

  def api_validate!(attrs, kind)
    raise ArgumentError unless (attrs.keys - PUBLIC_FIELDS).empty?
    attrs.each do |key, value|
      raise ArgumentError if (Proxy::AVAILABILITY_FIELDS.include?(key) || Proxy::ERROR_PAGE_FIELDS.include?(key)) && kind != 'hosts'
      valid = case key
              when 'upstream_ca_pem' then value.is_a?(String) && value.bytesize <= 65_536
              when 'offline_html', 'maintenance_html', 'error_html' then value.is_a?(String) && value.bytesize <= 262_144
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
    row = row.except(*Proxy::AVAILABILITY_FIELDS, *Proxy::ERROR_PAGE_FIELDS, 'connection_mode') if type
    if row['locations']
      row['locations'] = row['locations'].map { |l| l.slice('scheme','target','path','port') }
    end
    if record.key?('type')
      secure = Proxy.https_enabled?(record)
      row['http2'] = secure && record.fetch('http2', true)
      row['http3'] = secure && record.fetch('http3', true)
    elsif !type
      row['connection_mode'] = Gate.connection_mode(record)
      row['http3'] = record.fetch('http3', true)
    end
    row['upstream_http_version'] = record.fetch('upstream_http_version', '1.1') if !type && record['type'] == 'proxy'
    return row unless type
    output = {'id'=>row['id'], 'meta'=>{}}
    NPM_MAP.fetch(type).each { |key, field| output[key] = row[field] if row.key?(field) }
    output['certificate_id'] ||= 0
    if type == 'proxy'
      output['access_list_id'] = api_assigned_id(record)
      output['locations'] = Array(row['locations']).map.with_index do |location, index|
        result = location.transform_keys(LOCATION.invert)
        policy = record['locations'][index]['access']
        if policy
          id = api_assigned_id(policy)
          result['access_list_id'] = id if id.positive?
          result['access_managed_externally'] = true unless id.positive?
        end
        result
      end
    elsif type == 'redirect'
      scheme, dest = row['redirect_url'].to_s.split('://', 2)
      output.merge!('forward_scheme'=>scheme == '$scheme' ? 'auto' : scheme, 'forward_domain_name'=>dest)
    end
    output
  end
end
