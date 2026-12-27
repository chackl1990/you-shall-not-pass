# frozen_string_literal: true

module ApiRoutes
  ASSIGNMENTS = {
    'proxy_hosts'=>['hosts','proxy','proxy_host_ids'],
    'redirection_hosts'=>['hosts','redirect','redirection_host_ids'],
    'dead_hosts'=>['hosts','dead','dead_host_ids'],
    'streams'=>['streams',nil,'stream_ids']
  }.freeze

  def api_users(identifier, action)
    uid = identifier == 'me' ? @actor['id'] : identifier&.to_i
    own = uid == @actor['id']
    return api_error(403) unless @actor['admin'] || own
    user = Store.get('users', uid) if uid
    return api_error(404) if uid && !user
    if action
      if action == 'login'
        return api_error(405) unless @req.post?
        return api_error(403) unless @actor['admin'] && ApiTokens.manager_target?(user) && api_confirm_admin?
        preview = ApiTokens.start_preview(@bearer,@ip,@actor,user)
        return json(preview.merge(user:api_user(user)))
      end
      return api_update_permissions(user) if action == 'permissions'
      return api_password(user, own) if action == 'auth'
      return api_authenticator(user, action) if own
      return api_error(403)
    end
    if @req.get?
      return json(api_user(user)) if uid
      users = api_filter(Store.all('users'), 'username', 'email', 'name', 'nickname')
      return json(users.map { |row| api_user(row) })
    end
    if uid && @req.delete?
      return api_error(403) unless @actor['admin'] && !own && api_recent_confirmation?
      Management.delete('users', uid, @actor)
      return json(true)
    end
    return api_error(405) unless uid ? @req.put? : @req.post?
    return api_error(403) unless @actor['admin'] && api_recent_confirmation?
    input = api_fields!(api_payload, %w[name email nickname roles is_disabled totp_required force_change auth])
    raise ArgumentError if input.empty? || (uid && input.key?('auth'))
    row = input.slice('name', 'nickname', 'email')
    row.each_value { |s| raise ArgumentError unless s.is_a?(String) && s.bytesize.between?(1,255) }
    raise ArgumentError if row.key?('email') && !row['email'].match?(/\A[^\s@]+@[^\s@]+\z/)
    if input.key?('roles')
      raise ArgumentError unless [[], ['admin']].include?(input['roles'])
      row['admin'] = input['roles'].include?('admin')
    end
    if uid
      row['id'] = uid
      # In Gate, username is immutable even when email changes.
      row['enabled'] = !api_boolean!(input['is_disabled']) if input.key?('is_disabled')
    else
      row['username'] = row.fetch('email')
      row['enabled'] = !api_boolean!(input.fetch('is_disabled', false))
      row['admin'] ||= false
      auth = api_fields!(input.fetch('auth'), %w[type secret])
      raise ArgumentError unless auth['type'] == 'password'
      row['password_hash'] = Identity.password_hash(auth.fetch('secret'))
    end
    %w[force_change totp_required].each { |k| row[k] = api_boolean!(input[k]) if input.key?(k) }
    json(api_user(Management.save('users', row, @actor)), uid ? 200 : 201)
  end

  def api_user(row)
    result = row.slice('id','name','nickname','email','username','force_change','totp_required')
    result.merge!('is_disabled'=>!row['enabled'], 'roles'=>row['admin'] ? ['admin'] : [])
    if @req.GET.fetch('expand','').to_s.split(',').include?('permissions')
      result['permissions'] = api_permissions(row)
    end
    result
  end

  def api_password(user, own)
    return api_error(405) unless @req.put?
    input = api_fields!(api_payload, %w[type current secret force_change])
    raise ArgumentError unless input['type'] == 'password'
    return api_error(403) unless api_recent_confirmation?
    if own
      return api_error(429) if login_wait || auth_budget(user['username'],'confirmation')
      checked = limited_auth(false) { Identity.matches?(user['password_hash'],input['current']) }
      unless Access.attempt('admin',@ip,checked)
        auth_budget(user['username'],'confirmation',failed:true)
        login_delay
        return api_error(403)
      end
    end
    raise ArgumentError if Identity.matches?(user['password_hash'], input['secret'])
    change = {'id'=>user['id'], 'password_hash'=>Identity.password_hash(input['secret']),
              'force_change'=>api_boolean!(input.fetch('force_change', false))}
    Store.db.transaction(mode: :immediate) do
      raise Management::Forbidden unless ApiTokens.lookup(@bearer) && Store.get('users', user['id']) == user
      # A manager can only change their own password here, never roles.
      Identity.revoke(user['id'])
      Store.save('users', user.merge(change))
      Management.audit(@actor, 'Changed password', "users:#{user['id']}")
    end
    json(true)
  end

  def api_permissions(user)
    setting = user['admin'] ? 'manage' : 'hidden'
    permissions = {'visibility'=>user['admin'] ? 'all' : 'user', 'access_lists'=>setting,
                   'certificates'=>setting,'meta'=>{}}
    ASSIGNMENTS.each do |key, (kind, type, field)|
      ids = Store.all(kind).filter_map do |resource|
        next if type && resource['type'] != type
        resource['id'] if Array(resource['manager_ids']).include?(user['id'])
      end
      permissions[key] = ids.empty? ? setting : 'manage'
      permissions['meta'][field] = ids
    end
    permissions
  end

  def api_update_permissions(user)
    return api_error(405) unless @req.put?
    return api_error(403) unless @actor['admin'] && !user['admin'] && api_recent_confirmation?
    input = api_fields!(api_payload, ASSIGNMENTS.keys + %w[access_lists certificates visibility meta])
    raise ArgumentError unless input.fetch('visibility','user') == 'user'
    %w[access_lists certificates].each { |key| raise ArgumentError if input.fetch(key,'hidden') != 'hidden' }
    meta = api_fields!(input.fetch('meta',{}), ASSIGNMENTS.values.map(&:last))
    raise ArgumentError if (input.keys & ASSIGNMENTS.keys).empty?
    Store.db.transaction(mode: :immediate) do
      reload = false
      ASSIGNMENTS.each do |key, (kind, type, field)|
        next unless input.key?(key) || meta.key?(field)
        ids = meta.fetch(field, [])
        raise ArgumentError unless ids.is_a?(Array) && ids.all? { |i| i.is_a?(Integer) && i.positive? }
        raise ArgumentError unless input[key] == (ids.empty? ? 'hidden' : 'manage')
        rows = Store.all(kind).select { |r| !type || r['type'] == type }
        raise ArgumentError unless (ids - rows.map { |r| r['id'] }).empty?
        rows.each do |row|
          managers = Array(row['manager_ids'])
          changed = ids.include?(row['id']) ? managers | [user['id']] : managers - [user['id']]
          next if managers == changed
          # Even the implicit proxy root uses a selector bound to manager_ids.
          reload ||= type == 'proxy' && row.fetch('enabled', true)
          Store.save(kind, row.merge('manager_ids'=>changed))
          Management.audit(@actor, 'Changed managers', "#{kind}:#{row['id']}")
        end
      end
      Identity.revoke(user['id'])
      Management.audit(@actor, 'Changed assignments', "users:#{user['id']}")
      Proxy.apply if reload
    end
    json(api_permissions(user))
  end

  def api_authenticator(user, action)
    enabled = !user['totp_secret'].to_s.empty?
    codes = Store.db[:recovery_codes].where(uid:user['id'])
    if action == '2fa' && @req.get?
      remaining = enabled ? codes.where(enrollment:Identity.digest(user['totp_secret'])).count : 0
      return json({enabled:enabled, backup_codes_remaining:remaining})
    end
    return api_error(405) unless @req.post? || (@req.delete? && action == '2fa')
    raise Management::Forbidden if Access.lock('admin', @ip) == :soft
    return api_error(403) unless api_recent_confirmation?
    return api_error(429) if login_wait || auth_budget(user['username'],'otp')
    # The pending enrollment is bound to this token and IP. A pending
    # enrollment is never usable as an active browser session or API token.
    verifier = Identity.digest(JSON.generate(['enroll',@bearer,@ip]))
    pending = Identity.identities.where(uid:user['id'], step:'api_enroll', verifier:verifier)
    Store.db.transaction(mode: :immediate) do
      raise Management::Forbidden unless ApiTokens.lookup(@bearer) == user
      if action == '2fa' && @req.post?
        raise ArgumentError if enabled
        secret = ROTP::Base32.random
        pending.delete
        Identity.identities.insert(uid:user['id'], step:'api_enroll', verifier:verifier,
          scope:'admin', fingerprint:Identity.fingerprint('admin',{},user), boot:Identity::BOOT,
          pending:Store.encrypt(secret), expires:Time.now.to_i+300)
        next json({secret:secret, otpauth_url:ROTP::TOTP.new(secret,issuer:'Authenticator').provisioning_uri(user['username'])})
      end
      input = api_fields!(api_payload, ['code'])
      if action == '2fa/enable'
        row = pending.first
        raise ArgumentError unless !enabled && row && row[:expires] > Time.now.to_i
        encrypted = row[:pending]
      else
        raise ArgumentError unless enabled
        encrypted = user['totp_secret']
      end
      unless Identity.accept_code(Store.decrypt(encrypted),input['code'])
        Access.attempt('admin', @ip, false)
        auth_budget(user['username'],'otp',failed:true)
        login_delay
        next api_error(403)
      end
      if @req.delete?
        raise Management::Forbidden if user['totp_required']
        codes.delete
        user['totp_secret'] = nil
      elsif action == '2fa/enable'
        user['totp_secret'] = encrypted
      end
      Identity.revoke(user['id'])
      Store.save('users',user)
      Management.audit(@actor, "Authenticator #{@req.delete? ? 'disabled' : action.split('/').last}", "users:#{user['id']}")
      @req.delete? ? json(true) : json({backup_codes:Identity.generate_recovery(user)})
    end
  end
end
