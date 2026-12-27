# frozen_string_literal: true

module ApiRoutes
  # Only implemented routes are advertised. Public clients must authenticate
  # even for health, schema and version-related paths.
  def api_operations(path)
    return json({status:'OK',setup:true}) if path == '/api' && @req.get?
    if path == '/api/version/check'
      return api_error(403) unless @actor['admin']
      return api_error(405) unless @req.get?
      current, latest = %w[GATE_REVISION GATE_LATEST_REVISION].map do |key|
        revision = ENV[key].to_s
        revision if revision.match?(/\A[a-zA-Z0-9._+-]{1,128}\z/) && revision != 'unknown'
      end
      state = Updates.state
      if state['checked']
        return json({current:Updates.running, latest:state['sha'], update_available:state['sha'] && state['available']})
      end
      return json({current:current,latest:latest,update_available:current && latest && current != latest})
    end
    if path == '/api/schema' && @req.get?
      return api_error(403) unless @actor['admin']
      return json(api_schema)
    end
    if path.start_with?('/api/logs/')
      return api_error(405) unless @req.get?
      return path.end_with?('/sources') ? api_log_sources : api_log_tail
    end
    return api_error(405) unless path.start_with?('/api/settings')
    return api_error(403) unless @actor['admin']
    row = Store.settings
    if @req.put? && path.end_with?('/default-site')
      return api_error(403) unless api_recent_confirmation?
      body = api_fields!(api_payload,%w[value meta])
      meta = api_fields!(body.fetch('meta',{}),%w[redirect html])
      value = body.fetch('value',row.fetch('default_site','block'))
      raise ArgumentError unless value == 'congratulations' || Management::DEFAULT_SITES.include?(value)
      update = {'id'=>row['id'], 'default_site'=>value == 'congratulations' ? 'welcome' : value}
      meta.each do |key,val|
        raise ArgumentError unless val.is_a?(String)
        update[key == 'html' ? 'default_html' : 'default_redirect_url'] = val
      end
      row = Management.save('settings',update,@actor)
    elsif !@req.get?
      return api_error(405)
    end
    value = row.fetch('default_site','block')
    value = RequestBlock.status(row) if value == 'block'
    result = {id:'default-site', value:value == 'welcome' ? 'congratulations' : value,
              name:'Default site', meta:{}}
    result[:meta][:html] = row['default_html'] if value == 'html'
    result[:meta][:redirect] = row['default_redirect_url'] if value == 'redirect'
    json(path == '/api/settings' ? [result] : result)
  end

  def api_schema
    map = {'/'=>'get','/schema'=>'get','/tokens'=>'get post delete','/tokens/2fa'=>'post',
      '/users'=>'get post','/users/{userID}'=>'get put delete','/users/{userID}/auth'=>'put',
      '/users/{userID}/login'=>'post','/version/check'=>'get',
      '/users/{userID}/permissions'=>'put','/users/{userID}/2fa'=>'get post delete',
      '/users/{userID}/2fa/enable'=>'post','/users/{userID}/2fa/backup-codes'=>'post',
      '/settings'=>'get','/settings/{settingID}'=>'get put','/logs/sources'=>'get','/logs/tail'=>'get',
      '/audit-log'=>'get','/audit-log/{id}'=>'get','/reports/hosts'=>'get',
      '/nginx/access-lists'=>'get post','/nginx/access-lists/{listID}'=>'get put delete',
      '/nginx/certificates'=>'get post','/nginx/certificates/{certID}'=>'get delete',
      '/nginx/certificates/dns-providers'=>'get','/nginx/certificates/validate'=>'post',
      '/nginx/certificates/test-http'=>'post','/nginx/certificates/{certID}/upload'=>'post',
      '/nginx/certificates/{certID}/download'=>'get','/nginx/certificates/{certID}/renew'=>'post',
      '/nginx/certificates/{certID}/revoke'=>'post'}
    NPM_TYPES.each_key do |resource|
      key = "/nginx/#{resource}"
      id = resource == 'streams' ? 'streamID' : 'hostID'
      map[key] = 'get post'
      map["#{key}/{#{id}}"] = 'get put delete'
      %w[enable disable].each { |action| map["#{key}/{#{id}}/#{action}"] = 'post' }
    end
    paths = map.to_h do |route, methods|
      entry = methods.split.to_h do |method|
        op = {responses:{'2XX'=>{description:'Success'},'default'=>{description:'Error'}}}
        op[:security] = [] if method == 'post' && route.start_with?('/tokens')
        [method, op]
      end
      ids = route.scan(/\{(\w+)\}/).flatten
      entry[:parameters] = ids.map { |id| {name:id,in:'path',required:true,schema:{type:'string'}} } unless ids.empty?
      [route,entry]
    end
    {openapi:'3.0.3', info:{title:'Management API compatibility routes',version:'preview'},
     servers:[{url:'/api'}],security:[{bearerAuth:[]}],
     components:{securitySchemes:{bearerAuth:{type:'http',scheme:'bearer'}}}, paths:paths}
  end

  def api_log_sources
    hosts = {'proxy'=>[], 'redirection'=>[], 'dead'=>[], 'stream'=>[]}
    %w[hosts streams].each do |kind|
      api_visible(kind).each do |row|
        type = kind == 'streams' ? 'stream' : row['type']
        next if type == 'management' # Console requests use the admin scope.
        type = 'redirection' if type == 'redirect'
        label = kind == 'streams' ? "Port #{row['incoming_port']}" : Array(row['domains']).join(', ')
        hosts.fetch(type) << {id:row['id'],label:label}
      end
    end
    sources = {hosts:hosts}
    if @actor['admin']
      sources[:system] = {label:'Audit log'}
      sources[:letsencrypt] = {label:'ACME certificate status'}
    end
    json(sources)
  end

  def api_log_tail
    params = api_fields!(@req.GET, %w[type host_type host_id channel search lines])
    limit = Integer(params.fetch('lines','200'),10)
    search = params.fetch('search','')
    raise ArgumentError unless (1..1000).cover?(limit) && search.is_a?(String) && search.length <= 200
    if params['type'] == 'host'
      id = Integer(params.fetch('host_id'),10)
      kind = params['host_type'] == 'stream' ? 'streams' : 'hosts'
      entry = Store.get(kind,id)
      return api_error(404) unless entry && Management.permitted?(@actor,kind,entry)
      type = params['host_type'] == 'redirection' ? 'redirect' : params['host_type']
      return api_error(404) if kind == 'hosts' && (entry['type'] == 'management' || entry['type'] != type)
      raise ArgumentError unless %w[access error].include?(params['channel'])
      rows = Logbook.recent_http.select { |line| line['scope'] == "#{kind}:#{id}" }
      rows.select! { |line| line['status'].to_i >= 400 } if params['channel'] == 'error'
      rows.map! { |row| row.slice('at','method','ip','status','bytes') }
    else
      return api_error(403) unless @actor['admin']
      rows = case params['type']
             when 'system'
               Store.recent('audit',1000).map { |r| r.slice('at','actor','scope','action') }
             when 'letsencrypt'
               Store.all('certificates').reverse.filter_map do |r|
                 r.slice('id','name','status','expires_at','next_attempt','failures') if r['type'] == 'acme'
               end
             else raise ArgumentError
             end
    end
    lines = rows.map { |row| JSON.generate(row) }
    lines.select! { |line| line.downcase.include?(search.downcase) } unless search.empty?
    json({lines:lines.take(limit).reverse, truncated:lines.size > limit, size:lines.sum(&:bytesize), exists:!rows.empty?})
  end
end
