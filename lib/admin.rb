# frozen_string_literal: true

module Admin
  NAMES = {'hosts'=>'Hosts','streams'=>'Streams','users'=>'Management users','user_lists'=>'User lists','members'=>'List members',
           'lists'=>'Access lists','locks'=>'Security','settings'=>'Settings','certificates'=>'Certificates'}.freeze
  COMMON = %w[name enabled target port certificate_id default_rule conflict allow_ids deny_ids bypass_ids
              logic login user_list_ids otp_bypass_ids manager_ids].freeze
  FIELDS = {
    'hosts'=>COMMON + %w[type domains scheme websockets cache block_exploits forward_auth advanced locations
                         redirect_url redirect_code preserve_path force_ssl http2 hsts hsts_subdomains cloudflare_only],
    'streams'=>COMMON + %w[incoming_port tcp udp stream_tls auth_domain timeout],
    'users'=>%w[username name enabled admin totp_required email force_change],
    'user_lists'=>%w[name enabled type ldap_host ldap_port ldap_dn],
    'members'=>%w[list_id username name enabled email totp_required force_change],
    'lists'=>%w[name type entries list_ids enabled url format column interval description],
    'settings'=>%w[timezone management_domain management_certificate_id global_ids trusted_proxies dns_grace geoip_url retention advanced_http default_site default_redirect_url default_html],
    'locks'=>%w[rule type scope expires_at]
  }.freeze
  BOOLEAN = %w[enabled websockets cache block_exploits forward_auth preserve_path force_ssl http2 hsts
               hsts_subdomains cloudflare_only tcp udp stream_tls admin totp_required force_change].freeze
  NUMBERS = %w[port ldap_port list_id incoming_port timeout redirect_code certificate_id management_certificate_id
               dns_grace retention expires_at interval].freeze

  def navigation
    links = {
      'Workspace'=>[['/','Overview','M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z'],
                    ['/hosts','Hosts','M3 4h18v6H3z M3 14h18v6H3z M6 7h1 M6 17h1'],
                    ['/streams','Streams','M3 7h18l-4 -4 M21 17H3l4 4']],
      'Access'=>[['/users','Management users','M8 7a4 4 0 1 0 8 0a4 4 0 1 0 -8 0 M4 21v-2a6 5 0 0 1 6 -5h4a6 5 0 0 1 6 5v2'],
                 ['/user_lists','User lists','M3 7h7v5H3z M14 7h7v5h-7z M6 12v5h12v-5'],
                 ['/lists','Access lists','M9 5h12 M9 12h12 M9 19h12 M3 5h1 M3 12h1 M3 19h1'],
                 ['/locks','Security','M12 3 3 6v5q1 7 9 10 8-3 9-10V6z M8 12l3 3 5-6'],
                 ['/certificates','Certificates','M6 9a6 6 0 1 0 12 0a6 6 0 1 0 -12 0 M8 14l-2 7 6-3 6 3-2-7']],
      'Operations'=>[['/logs','Logs','M4 3h16v18H4z M8 8h8 M8 12h8 M8 16h4'],
                     ['/migration','NPM import','M12 3v12 M7 10l5 5 5-5 M4 16v5h16v-5'],
                     ['/config','Nginx','M8 6l-6 6 6 6 M16 6l6 6-6 6 M14 3l-4 18'],
                     ['/settings','Settings','M4 6h16 M4 12h16 M4 18h16 M9 4v4 M16 10v4 M7 16v4']]
    }
    links['Access'].select! { |url,*| url == '/locks' } unless @user['admin']
    links['Operations'].select! { |url,*| url == '/logs' } unless @user['admin']
    links
  end

  def visible(kind)
    Store.all(kind).select { |row| Management.permitted?(@user,kind,row) }
  end

  def admin_routes
    case @path
    when '/' then return render('dashboard','Overview')
    when '/logs'
      @scope_filter = @params['scope']
      raise Management::Forbidden unless @scope_filter.to_s.empty? || Management.scoped?(@user,@scope_filter)
      return render('logs','Logs')
    when '/locks' then return render('locks','Security') if @req.get?
    when '/migration','/config','/certificates/ca.pem'
      raise Management::Forbidden unless @user['admin']
      return operations
    end
    match = %r{\A/(hosts|streams|users|user_lists|members|lists|settings|locks|certificates)(?:/(new|\d+)(?:/(delete|renew|refresh|rollback|revoke))?)?\z}.match(@path)
    return json({error:'Not found'},404) unless match
    @kind, id, action = match.captures
    id = '1' if @kind == 'settings'
    if !@user['admin'] && !Management::RESOURCES.include?(@kind) && !(@kind == 'locks' && action == 'delete')
      raise Management::Forbidden
    end
    @record = id && id != 'new' ? Store.get(@kind,Integer(id)) : nil
    raise ArgumentError, 'Record not found' if id && id != 'new' && !@record
    if @record
      raise Management::Forbidden unless Management.permitted?(@user,@kind,@record)
      @scope_filter = "#{@kind}:#{id}"
    end
    if @kind == 'members'
      @parent = Store.get('user_lists', @record&.dig('list_id') || @params['list_id'])
      raise ArgumentError, 'Choose a user list' unless @parent
    end
    return mutate(action) if @req.post?
    return json({error:'Method not allowed'},405) if action
    title = NAMES.fetch(@kind)
    if !id
      @items = visible(@kind)
      if @user['admin']
        @new_url = "/#{@kind}/new"
        @new_label = "Add #{title.downcase.delete_suffix('s')}"
      end
      return render('index',title)
    end
    raise Management::Forbidden unless @user['admin'] || @record
    @record ||= {'enabled'=>true}
    return render('certificates','New certificate') if @kind == 'certificates'
    render(@kind == 'lists' ? 'lists' : 'editor', @record['id'] ? (@record['name'].to_s.empty? ? title : @record['name']) : "Add #{title.downcase.delete_suffix('s')}")
  end

  def operations
    case @path
    when '/migration'
      if @req.post?
        @report = @params['action']=='import' ? Migration.import(@params.fetch('snapshot','')) : Migration.preview
        Management.audit(@user,'Imported NPM database','admin') if @params['action']=='import'
      end
      render('migration','NPM import')
    when '/config'
      Proxy.apply if @req.post?
      render('config','Nginx configuration')
    else
      [200,App::HEADERS.merge('content-type'=>'application/x-pem-file','content-disposition'=>'attachment; filename="gate-ca.pem"'),[Certificates.ca_pem]]
    end
  end

  def form_data
    result = @record ? {'id'=>@record['id']} : {}
    FIELDS.fetch(@kind).each do |key|
      next if !@user['admin'] && %w[advanced locations manager_ids].include?(key)
      value = @params[key]
      result[key] = if BOOLEAN.include?(key)
                      value == '1'
                    elsif key.end_with?('_ids')
                      Array(value).reject(&:empty?).map { |v| Integer(v,10) }.uniq
                    elsif NUMBERS.include?(key)
                      next if value.to_s.empty? && !key.end_with?('certificate_id')
                      value.to_s.empty? ? nil : Integer(value,10)
                    elsif %w[domains entries trusted_proxies].include?(key)
                      value.to_s.split(/[\s,]+/).reject(&:empty?).uniq
                    elsif key == 'locations'
                      JSON.parse(value.to_s.empty? ? '[]' : value)
                    else
                      next if value.nil?
                      value.to_s.strip
                    end
    end
    if @kind == 'users' || (@kind == 'members' && @parent['type']=='local')
      fields = sealed_fields
      if !fields['password'].to_s.empty?
        raise ArgumentError, 'Passwords do not match' if fields['password'] != fields['confirm']
        result['password_hash'] = Identity.password_hash(fields['password'])
      end
    end
    result['totp_secret'] = nil if %w[users members].include?(@kind) && @params['reset_totp']=='1'
    if Management::RESOURCES.include?(@kind)
      keys = Array(@record&.dig('totp_keys')).dup
      Array(@params['remove_keys']).map { |i| Integer(i) }.uniq.sort.reverse_each { |i| keys.delete_at(i) }
      if !@params['new_key'].to_s.strip.empty?
        name = @params['new_key'].strip
        raise ArgumentError, 'Duplicate key name' if keys.any? { |key| key['name'] == name }
        @secret = ROTP::Base32.random
        keys << {'name'=>name,'secret'=>Store.encrypt(@secret)}
        uri = ROTP::TOTP.new(@secret,issuer:'NginxRubyGate').provisioning_uri(name)
        @qr = RQRCode::QRCode.new(uri).as_svg(module_size:4,use_path:true)
      end
      result['totp_keys'] = keys
    end
    result
  end

  def mutate(action)
    id = @record&.fetch('id')
    if action == 'delete'
      Management.delete(@kind,id,@user)
    elsif action
      raise Management::Forbidden unless @user['admin']
      case [@kind,action]
      when ['certificates','renew'] then Certificates.renew(id)
      when ['lists','refresh']
        raise ArgumentError, 'Only feed lists can be downloaded' unless @record['type']=='feed'
        Feeds.refresh(@record)
      when ['hosts','rollback'], ['streams','rollback']
        rev = Store.get('revisions',Integer(@params['revision']))
        raise ArgumentError, 'Revision not found' unless rev && rev['scope'] == @scope_filter
        Management.save(@kind,JSON.parse(Store.decrypt(rev['snapshot'])),@user)
      when ['streams','revoke'] then Gate.clear_leases(id)
      else raise Management::Forbidden
      end
    elsif @kind == 'certificates'
      raise Management::Forbidden unless @user['admin']
      data = @params.slice('type','name','domains','fullchain','email','dns_provider','propagation')
      %w[terms staging].each { |key| data[key] = @params[key]=='1' }
      record = Certificates.issue(data.merge(sealed_fields.slice('private_key','dns_credentials')))
      Management.audit(@user,'Added certificate',"certificates:#{record['id']}")
    else
      @record = Management.save(@kind,form_data,@user)
      return render('key','Save this authenticator key') if @secret
    end
    return redirect("/user_lists/#{@parent['id']}?saved=1") if @parent
    return redirect("/user_lists/#{@record['id']}?saved=1") if @kind=='user_lists' && !action
    redirect("/#{@kind}?saved=1")
  end
end
