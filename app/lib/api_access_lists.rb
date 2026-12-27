# frozen_string_literal: true

module ApiRoutes
  # The NPM resource is a named combination of Gate's native user list
  # and first-match networks. It owns no extra password store.
  def api_access_lists(id)
    return api_error(403) unless @actor['admin']
    return api_error(403) unless @req.get? || api_recent_confirmation?
    Store.db.transaction(mode: @req.get? ? :deferred : :immediate) do
      current = Store.get('api_acls',id) if id
      next api_error(404) if id && !current
      if @req.get?
        next json(api_acl_view(current)) if id
        next json(api_filter(Store.all('api_acls'),'name').map { |r| api_acl_view(r) })
      end
      if id && @req.delete?
        raise ArgumentError unless api_acl_hosts(current).empty?
        api_acl_check!(current)
        api_acl_members(current).each { |m| Management.delete('members',m['id'],@actor) }
        Management.delete('user_lists',current['list_id'],@actor,acl_id:id) if current['list_id']
        current['networks'].each_value { |net| Management.delete('lists',net,@actor,acl_id:id) }
        Store.delete('api_acls',id)
        Management.audit(@actor,'Removed access list',"api_acls:#{id}")
        next json(true)
      end
      next api_error(405) unless id ? @req.put? : @req.post?
      input = api_fields!(api_payload,%w[name pass_auth satisfy_any items clients])
      row = current || {'pass_auth'=>false,'satisfy_any'=>false,'networks'=>{},'clients'=>[]}
      api_acl_check!(row)
      before = current && api_acl_hosts(current)
      row = row.merge(input.slice('name','pass_auth','satisfy_any','clients'))
      raise ArgumentError unless row['name'].is_a?(String) && !row['name'].strip.empty?
      %w[pass_auth satisfy_any].each { |key| api_boolean!(row[key]) }
      if input.key?('items')
        api_acl_edit_members(row,input['items'])
        row['has_items'] = !input['items'].empty?
      end
      if input.key?('clients')
        rules = row['clients']
        raise ArgumentError unless rules.is_a?(Array) && rules.length <= 1_000
        rules.each do |rule|
          api_fields!(rule, %w[directive address])
          raise ArgumentError unless rule['address'].is_a?(String)
        end
        row['entries'] = Migration.converted_rules(rules)
        row['networks'] = row['networks'].dup
        row['entries'].each do |action,entries|
          next if !row['networks'][action] && entries.empty?
          fields = {'name'=>"#{row['name']} · #{action}", 'type'=>'network','enabled'=>true,'entries'=>entries}
          fields['id'] = row['networks'][action] if row['networks'][action]
          row['networks'][action] = Management.save('lists',fields,@actor)['id']
        end
      end
      # An empty assigned list is ambiguous and can turn a protected service public.
      raise ArgumentError if row['clients'].empty? && api_acl_members(row).empty?
      saved = Store.save('api_acls',row)
      if before && !before.empty?
        policy = api_assigned_policy(id)
        before.each do |host|
          updated = host['api_acl_id'] == id ? host.merge(policy) : host.dup
          if host['locations']
            updated['locations'] = host['locations'].map do |route|
              route.dig('access','api_acl_id') == id ? route.merge('access'=>policy) : route
            end
          end
          next if updated == host
          raise ArgumentError if host['migration_blocked']
          Management.validate_refs!(updated)
          Management.validate_resource!('hosts',updated)
          Store.save('revisions','scope'=>"hosts:#{host['id']}",'at'=>Time.now.to_i,
                                 'snapshot'=>Store.encrypt(JSON.generate(host)))
          Store.save('hosts',updated)
          Management.audit(@actor,'Updated access policy',"hosts:#{host['id']}")
        end
        Proxy.apply
      end
      Management.audit(@actor,id ? 'Changed access list' : 'Created access list',"api_acls:#{saved['id']}")
      json(api_acl_view(saved),id ? 200 : 201)
    end
  end

  def api_acl_members(row)
    return [] unless row['list_id']
    Store.all('members').select { |m| m['list_id'] == row['list_id'] }
  end

  def api_acl_edit_members(row,items)
    raise ArgumentError unless items.is_a?(Array) && items.size <= 100
    return if items.empty? && !row['list_id']
    fields = {'name'=>row['name'],'type'=>'local','enabled'=>true}
    fields['id'] = row['list_id'] if row['list_id']
    row['list_id'] = Management.save('user_lists',fields,@actor)['id']
    members = api_acl_members(row).to_h { |m| [m['username'],m] }
    seen = {}
    items.each do |item|
      api_fields!(item,%w[username password])
      name = item.fetch('username')
      raise ArgumentError unless name.is_a?(String) && !seen[name.downcase]
      seen[name.downcase] = true
      old = members.delete(name)
      password = item.fetch('password','')
      raise ArgumentError unless password.is_a?(String)
      next if old && password.empty?
      fields = {'username'=>name,'list_id'=>row['list_id'],'password_hash'=>Identity.password_hash(password)}
      old ? fields['id'] = old['id'] : fields['enabled'] = true
      Management.save('members',fields,@actor)
    end
    members.each_value { |m| Management.delete('members',m['id'],@actor) }
  end

  def api_acl_check!(row)
    if row['list_id']
      local = Store.get('user_lists',row['list_id'])
      raise ArgumentError unless local && local['type'] == 'local' && local['enabled']
    end
    row['networks'].each do |action,id|
      net = Store.get('lists',id)
      raise ArgumentError unless net && net['enabled'] && net['type'] == 'network' && net['entries'] == row['entries'][action]
    end
  end

  def api_acl_hosts(row)
    Store.all('hosts').select do |host|
      linked = [host] + Array(host['locations']).filter_map { |route| route['access'] }
      linked.select! { |source| source['api_acl_id'] == row['id'] }
      raise ArgumentError if linked.any? { |source| api_assigned_id(source) != row['id'] }
      !linked.empty?
    end
  end

  def api_assigned_id(host)
    return 0 unless host['api_acl_id']
    row = Store.get('api_acls',host['api_acl_id'])
    return 0 unless row
    policy = LocationPolicy.api_policy(row)
    normalized = { 'bypass_ids'=>[], 'otp_bypass_ids'=>[] }.merge(host)
    normalized.slice(*policy.keys) == policy ? row['id'] : 0
  end

  def api_assigned_policy(id)
    row = Store.get('api_acls',id) or raise ArgumentError
    api_acl_check!(row)
    raise ArgumentError if row['clients'].empty? && api_acl_members(row).empty?
    LocationPolicy.api_policy(row)
  end

  def api_acl_view(row)
    api_acl_check!(row)
    result = row.slice('id','name','pass_auth','satisfy_any','clients')
    result['items'] = api_acl_members(row).map { |member| member.slice('username') }
    hosts = api_acl_hosts(row)
    result['proxy_host_count'] = hosts.size
    if @req.GET.fetch('expand','').to_s.split(',').include?('proxy_hosts')
      result['proxy_hosts'] = hosts.map { |host| api_present(host,'proxy') }
    end
    result
  end
end
