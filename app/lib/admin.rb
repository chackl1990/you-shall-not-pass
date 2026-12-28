# frozen_string_literal: true

require_relative 'updates'
require_relative 'http_diagnostics'
require_relative 'upstream_probe'
require_relative 'maintenance'
require_relative 'backups'
require_relative 'import_review'

module Admin
  NAMES = {'hosts'=>'Hosts','streams'=>'Streams','users'=>'Management users','user_lists'=>'User lists','members'=>'List members',
           'lists'=>'Access lists','locks'=>'Security','settings'=>'Settings','certificates'=>'Certificates'}.freeze
  COMMON = %w[name enabled persist_access_log access_log_url access_log_paths target port certificate_id http3 default_rule conflict allow_ids deny_ids bypass_ids
              logic login user_list_ids otp_bypass_ids manager_ids].freeze
  FIELDS = {
    'hosts'=>COMMON + Proxy::AVAILABILITY_FIELDS + Proxy::ERROR_PAGE_FIELDS + %w[type domains scheme upstream_http_version upstream_verify upstream_insecure upstream_host upstream_tls_name upstream_ca_pem websockets cache block_exploits proxy_redirect proxy_buffering proxy_request_buffering upstream_keepalive acme_passthrough acme_port forward_auth advanced locations
                         redirect_url redirect_code preserve_path force_ssl http2 hsts hsts_subdomains cloudflare_only],
    'streams'=>COMMON + %w[incoming_port tcp udp stream_tls auth_domain timeout connection_mode connection_limit client_connection_limit],
    'users'=>%w[username name enabled admin totp_required email force_change],
    'user_lists'=>%w[name enabled type],
    'members'=>%w[list_id username name enabled email totp_required force_change],
    'lists'=>%w[name type entries list_ids enabled url format column interval description],
    'settings'=>Proxy::ERROR_PAGE_FIELDS + %w[blocked_response login_delay admin_remember remember_days session_hours api_token_days landlock_mode timezone management_domain management_certificate_id global_ids trusted_proxies log_interval access_log_redact_terms stream_check_interval dns_grace geoip_source geoip_url retention advanced_http default_site default_redirect_url default_html worker_mode worker_count quic_gso tls_session_cache native_metrics],
    'locks'=>%w[rule type scope expires_at]
  }.freeze
  BOOLEAN = %w[upstream_insecure upstream_verify admin_remember maintenance_enabled persist_access_log enabled websockets cache block_exploits proxy_redirect proxy_buffering proxy_request_buffering upstream_keepalive acme_passthrough forward_auth preserve_path force_ssl http2 http3 hsts
               hsts_subdomains cloudflare_only tcp udp stream_tls admin totp_required force_change quic_gso tls_session_cache native_metrics].freeze
  NUMBERS = %w[offline_port maintenance_port port acme_port list_id incoming_port timeout connection_limit client_connection_limit redirect_code certificate_id management_certificate_id
               dns_grace login_delay remember_days session_hours api_token_days log_interval retention expires_at interval worker_count].freeze

  # Include aliases from the installed tzdata so saved and browser zones survive edits.
  SERVER_ZONES = Dir.glob('**/*', base: '/usr/share/zoneinfo').select do |name|
    name.match?(%r{\A(?:[A-Za-z0-9_+-]+/)*[A-Za-z0-9_+-]+\z}) &&
      !name.match?(%r{\A(?:right/|posix/|localtime$|posixrules$|leapseconds$|Factory$)}) &&
      File.file?("/usr/share/zoneinfo/#{name}")
  end.sort.freeze

  HOST_TYPES = {'proxy'=>'Proxy host','redirect'=>'Redirection','dead'=>'404 host','management'=>'Management console'}.freeze
  LOGIN_METHODS = {'none'=>'No authentication','basic'=>'Basic authentication','gui'=>'GUI login','gui_totp'=>'GUI login + TOTP','totp'=>'TOTP only'}.freeze
  BLOCKED_RESPONSES = {'444'=>'Close connection without response (444)', '403'=>'Return Forbidden (403)'}.freeze
  UNMATCHED_RESPONSES = {'block'=>'Follow Security → Blocked connection handling (default)',
                         **BLOCKED_RESPONSES, '404'=>'Return Not Found (404)', 'welcome'=>'Welcome page',
                         'redirect'=>'Redirect', 'html'=>'Custom HTML'}.freeze
  LIST_TYPES = {'addresses'=>'IP / Networks & Ranges / DNS', 'country'=>'Countries', 'feed'=>'IP feeds'}.freeze
  def rule_caption(rule, suffix = '')
    name, icon = rule == 'allow' ? ['Allow', '✅'] : ['Deny', '❌']
    %(<strong class="rule-caption rule-#{name.downcase}"><span aria-hidden="true">#{icon}</span> #{name}#{h suffix}</strong>)
  end

  def list_type_label(type)
    type == 'combined' ? 'Combined list (legacy)' : LIST_TYPES.fetch(type, LIST_TYPES['addresses'])
  end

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
                     ['/monitoring','Monitoring','M2 12h5l3-9 4 18 3-9h5'],
                     ['/backups','Backups','M3 5h18v6H3z M3 13h18v6H3z M6 8h1 M6 16h1'],
                     ['/migration','NPM import','M12 3v12 M7 10l5 5 5-5 M4 16v5h16v-5'],
                     ['/config','Angie','M8 6l-6 6 6 6 M16 6l6 6-6 6 M14 3l-4 18'],
                     ['/updates','Updates','M3 12a9 9 0 1 1 3 6.7 M3 5v7h7 M12 7v9 M8 12l4 4 4-4'],
                     ['/settings','Settings','M4 6h16 M4 12h16 M4 18h16 M9 4v4 M16 10v4 M7 16v4']]
    }
    links['Access'].select! { |url,*| url == '/locks' } unless @user['admin']
    links['Operations'].select! { |url,*| url == '/logs' } unless @user['admin']
    links['Operations'].reject! { |url,*| url == '/migration' } unless @user['admin'] && Migration.available?
    links
  end

  def member_counts
    list_id = Sequel.function(:json_extract, :payload, '$.list_id')
    Store.db[:records].where(kind:'members').group_and_count(list_id.as(:list_id)).to_hash(:list_id, :count)
  end

  def visible(kind)
    Store.all(kind).select { |row| Management.permitted?(@user,kind,row) }
  end

  def require_confirmation!(assigned: false)
    return if (@user['admin'] || assigned) && @action_confirmed
    raise ArgumentError, 'Confirm this action with your management credentials. No change was saved.'
  end

  # Consume the envelope before any resource transaction. Even a failed
  # validation or rollback must never make this confirmation reusable.
  def confirm_submission(payload)
    raise Management::Forbidden unless @req.ssl?
    wait = login_wait || auth_budget(@user['username'], 'confirmation')
    return retry_login(wait) if wait
    limited_auth(json({error:'Retry later'},429)) do
      fields = Identity.unseal(form_binding('/action-confirmation'), AuthForm.envelope(payload))
      raise Management::Forbidden unless fields['path'] == @path && fields['action'] == @params['action'].to_s
      verified = Identity.confirm_credentials?(@user, fields['password'], fields['code'])
      unless Access.attempt('admin', @ip, verified)
        auth_budget(@user['username'], 'confirmation', failed:true)
        login_delay
        return error_page('Credentials could not be confirmed. No change was saved.')
      end
      @action_confirmed = true
      nil
    end
  end

  # Read-only preview for edits that may only change a label or log preference.
  # Management.save repeats the decision inside its transaction.
  def resource_confirmation
    match = %r{\A/(hosts|streams)/([1-9]\d{0,18})\z}.match(@params['resource_path'].to_s)
    raise Management::Forbidden unless @req.post? && match
    @kind = match[1]
    @record = Store.get(@kind, Integer(match[2]))
    raise Management::Forbidden unless @record && Management.permitted?(@user, @kind, @record)
    # Generating a new key and its QR belongs only to the actual save.
    return json({required:true}) unless @params['new_key'].to_s.strip.empty?
    json({required: Management.sensitive_resource_change?(@record, form_data)})
  end

  def admin_routes
    if @req.post? && (payload = @params.delete('_confirmation'))
      failure = confirm_submission(payload)
      return failure if failure
    end
    @path = @path.delete_suffix('/') if @req.get? && @path != '/'
    case @path
    when '/' then return render('dashboard','Overview')
    when '/resource-confirmation' then return resource_confirmation
    when '/monitoring/history'
      return [404, App::HEADERS.dup, []] unless Store.monitoring? && @req.get?
      return [200, App::HEADERS.merge('content-type'=>'text/html; charset=utf-8'), [partial('http_history')]]
    when '/lists/check-entries'
      raise Management::Forbidden unless @user['admin'] && @req.query_string.empty?
      return json({error:'Method not allowed'},405) unless @req.post?
      entries = @params['entries'].to_s.split(/[\s,]+/).reject(&:empty?).uniq
      entries.each_with_index do |entry, index|
        begin
          Access.range(entry) unless Access.dns?(entry)
        rescue ArgumentError, IPAddr::Error
          return json({invalid:index})
        end
      end
      return json({valid:true})
    when '/hosts/test-upstream'
      raise Management::Forbidden unless @user['admin'] && @req.query_string.empty?
      return json({error:'Method not allowed'},405) unless @req.post?
      return json(UpstreamProbe.run(@params))
    when '/hosts/certificate'
      raise Management::Forbidden unless @user['admin']
      return json({error:'Method not allowed'},405) unless @req.post?
      return json({id: Certificates.preferred(host_domains)})
    when '/certificates/http-test'
      raise Management::Forbidden unless @user['admin']
      return json({error:'Method not allowed'},405) unless @req.post?
      raise Management::Forbidden unless @req.query_string.empty?
      mode = @params['mode']
      raise ArgumentError, 'Choose a test.' unless %w[local external].include?(mode)
      external = mode == 'external'
      raise Management::Forbidden if external && @params['consent'] != '1'
      domain = @params['domain']
      raise ArgumentError, 'Enter one DNS hostname.' unless domain.is_a?(String) && domain.ascii_only? && Access.dns?(domain)
      domain = domain.downcase
      if external && domain.match?(/\.(?:localhost|local|internal|test|invalid|example|home|lan|arpa|onion|[0-9]+)\z/)
        raise ArgumentError, 'Use a public hostname for external tests.'
      end
      Management.audit(@user, "Requested #{mode} HTTP-01 test", 'admin')
      report = HttpDiagnostics.run(domain, external:external)
      return error_page('A test of this type is already running or a restart is pending.') unless report
      return json(report) if @params['inline'] == '1'
      return redirect('/certificates?diagnostics=1#http-test')
    when '/certificates/status'
      raise Management::Forbidden unless @req.get? && @user['admin']
      return json(Certificates.statuses)
    when '/certificates/check', '/certificates/threshold'
      raise Management::Forbidden unless @user['admin']
      return json({error:'Method not allowed'},405) unless @req.post?
      if @path == '/certificates/check'
        Certificates.request_check
        Management.audit(@user, 'Requested certificate check', 'admin')
        return redirect('/certificates?log=1')
      end
      Certificates.recalculate_renewals(@params.fetch('renewal_divisor', ''))
      Management.audit(@user, "Changed renewal threshold to 1/#{Certificates.renewal_divisor}", 'admin')
      return redirect('/certificates?saved=1')
    when '/certificates/requests'
      raise Management::Forbidden unless @user['admin']
      return json({error:'Method not allowed'},405) unless @req.post?
      value = @params.fetch('enabled', '0')
      raise ArgumentError unless %w[0 1].include?(value)
      Certificates.set_requests(value == '1')
      Management.audit(@user, value == '1' ? 'Enabled ACME requests' : 'Paused ACME requests', 'admin')
      return redirect('/certificates?saved=1')
    when '/monitoring/allow'
      raise Management::Forbidden unless @user['admin']
      return json({error:'Method not allowed'},405) unless @req.post?
      require_confirmation!
      values = @req.POST['metrics_allow_ids']
      unless values.is_a?(Array) && values.first == '' && values.drop(1).all? { |id| id.is_a?(String) && id.match?(/\A[1-9]\d{0,18}\z/) }
        raise ArgumentError, 'Invalid metrics IP list selection.'
      end
      ids = values.drop(1).map(&:to_i).uniq
      Store.db.transaction(mode: :immediate) do
        Access.metrics_ranges(ids)
        Store.save('settings', Store.settings.merge('metrics_allow_ids'=>ids))
        Management.audit(@user, ids.empty? ? 'Removed metrics IP restriction' : 'Updated metrics IP allow lists', 'admin')
      end
      return redirect('/monitoring?saved=1')
    when '/monitoring/collection'
      raise Management::Forbidden unless @user['admin']
      return json({error:'Method not allowed'},405) unless @req.post?
      value = @req.POST['monitoring_enabled']
      raise ArgumentError, 'Choose whether to enable monitoring.' unless %w[0 1].include?(value)
      changes = {'id'=>1, 'monitoring_enabled'=>value == '1'}
      LogFiles::NETWORK_LOGS.each_value do |key, _|
        next unless @req.POST.key?(key)
        raise ArgumentError unless %w[0 1].include?(@req.POST[key])
        changes[key] = @req.POST[key] == '1'
      end
      Management.save('settings', changes, @user)
      return redirect('/monitoring?saved=1')
    when '/monitoring'
      raise Management::Forbidden unless @user['admin']
      @external_token = Monitoring.external_token?
      if @req.post?
        require_confirmation!
        raise Management::Forbidden if @external_token
        value = @req.POST['require_key']
        raise ArgumentError, 'Choose whether to require an API key.' unless %w[0 1].include?(value)
        Store.db.transaction(mode: :immediate) do
          Store.require_metrics_key(value == '1')
          Management.audit(@user, value == '1' ? 'Required a metrics API key' : 'Allowed metrics without an API key', 'admin')
        end
        return redirect('/monitoring?saved=1')
      end
      @metrics_allow_ids = Array(Store.settings['metrics_allow_ids'])
      @metrics_lists = Store.all('lists').select { |list| Access.metrics_list?(list) }
      @protected_scrape = Monitoring.protected_scrape?(@external_token)
      if @external_token
        @file_valid = !Monitoring.token.nil?
      elsif @protected_scrape
        @metrics_key = Store.metrics_key
      end
      return render('monitoring','Monitoring')
    when '/logs'
      @scope_filter = @params['scope']
      raise Management::Forbidden unless @scope_filter.to_s.empty? || Management.scoped?(@user,@scope_filter)
      @log_search = %w[access saved_access default].include?(@params['log']) ? @params['search'].to_s.strip : ''
      if @params['format'] == 'history'
        raise ArgumentError unless %w[access saved_access].include?(@params['log']) || LogFiles::SOURCES.key?(@params['log'])
        return json(AccessArchive.history(@user, Access.scope_labels(@user).keys,
                                          scope: @scope_filter.to_s, ip: @params['ip'].to_s.strip,
                                          cursor: @params['cursor'].to_s, kind: @params['log'], search: @log_search))
      end
      if @params['format'] == 'lines'
        if !Store.monitoring? && %w[errors access saved_access ruby_management ruby_public ruby_relay default tls_rejected].include?(@params['log'])
          raise Management::Forbidden unless @user['admin'] || %w[access saved_access].include?(@params['log'])
          return [204, App::HEADERS.dup, []]
        end
        if @params['window'] == '1'
          return json(AccessArchive.live_page(@user, Access.scope_labels(@user).keys, kind: @params['log'],
                      scope: @scope_filter.to_s, ip: @params['ip'].to_s.strip, search: @log_search))
        end
        return json(Logbook.text(@params['log'], @user, scope: @scope_filter.to_s,
                                  ip: @params['ip'].to_s.strip, search: @log_search))
      end
      return render('logs','Logs')
    when '/locks' then return render('locks','Security') if @req.get?
    when '/updates/status'
      raise Management::Forbidden unless @req.get? && @user['admin']
      return json({required: Maintenance.required, busy: Updates.busy?, certificate_busy: Maintenance.certificate_busy?, restarting: Maintenance.restart_target})
    when '/updates'
      raise Management::Forbidden unless @user['admin']
      if @req.post?
        require_confirmation! unless %w[check check_patch check_gems].include?(@params['action'])
        if Maintenance::ACTIONS.include?(@params['action'])
          Maintenance.submit(@params, @user)
          if %w[patch check_patch].include?(@params['action'])
            component = @params.fetch('component')
            return redirect("/updates?runtime=#{component}#runtime-#{component}")
          end
        else
          Updates.submit(@params, @user)
        end
        return redirect('/updates')
      end
      return render('updates','Updates')
    when '/backups'
      raise Management::Forbidden unless @user['admin']
      if @req.post? && @params['action'] == 'restore'
        wait = login_wait || auth_budget(@user['username'], 'confirmation')
        return retry_login(wait) if wait
        return limited_auth(json({error:'Retry later'}, 429)) do
          fields = sealed_fields
          Backups.perform(@params.merge('backup_id'=>fields['backup_id']), @user, password: fields['password'], code: fields['code'], ip: @ip)
          redirect('/backups')
        rescue Backups::WrongPassword
          auth_budget(@user['username'], 'confirmation', failed:true)
          login_delay
          error_page("Incorrect management password. Retry in #{login_wait} seconds.")
        end
      end
      if @req.post?
        Backups.perform(@params, @user)
        return redirect('/backups?saved=1')
      end
      begin
        @snapshots = Backups.entries
      rescue BackupSnapshot::Invalid, SystemCallError, IOError
        @snapshots = nil
      end
      if @params['restore'] && @snapshots
        @snapshot = @snapshots.find { |item| item[:name] == @params['restore'] }
        raise ArgumentError, 'Select an existing snapshot.' unless @snapshot
        raise ArgumentError, 'Restore requires the managed Docker container.' unless Maintenance.enabled?
        @editor_title = 'Restore snapshot'
        @return_url = '/backups'
        @editor = partial('restore')
      end
      return render('backups','Backups')
    when '/migration','/config','/certificates/ca.pem'
      raise Management::Forbidden unless @user['admin']
      require_confirmation! if @req.post?
      return operations
    end
    match = %r{\A/(hosts|streams|users|user_lists|members|lists|settings|locks|certificates)(?:/(new|\d+)(?:/(delete|timeout|renew|refresh|rollback|revoke|replace|download|inspect))?)?\z}.match(@path)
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
      raise ArgumentError, 'Choose a local user list' unless @parent && (@parent['type'] == 'local' || action == 'delete')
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
    if @kind == 'hosts' && !@record['id']
      @record.merge!(Proxy.new_host).merge!('certificate_id'=>'auto')
    end
    if @kind == 'certificates'
      if @record['id']
        return render('certificate_detail', @record['name'])
      end
      @plan = Store.get('certificate_plans', @params['plan']) if @params['plan']
      return render('certificates', 'New certificate')
    end
    render(@kind == 'lists' ? 'lists' : 'editor', @record['id'] ? (@record['name'].to_s.empty? ? title : @record['name']) : "Add #{title.downcase.delete_suffix('s')}")
  end

  def operations
    case @path
    when '/migration'
      return json({error:'Not found'},404) unless Migration.available?
      if @req.post?
        case @params['action']
        when 'import'
          @report = Migration.import(@params.fetch('snapshot',''))
          Management.audit(@user,'Imported NPM database','admin')
        when 'default'
          ImportReview.apply_default(@params['report'],@user)
          return redirect('/migration?saved=1')
        when 'assign'
          @assigned = ImportReview.assign(@params['plan'], @params['certificate'], @user)
          @report = Store.get('imports', @params['report'])
        else
          @report = Migration.preview
        end
      elsif @params['report']
        @report = Store.get('imports', @params['report'])
      end
      render('migration','NPM import')
    when '/config'
      Proxy.apply if @req.post?
      render('config','Angie configuration')
    else
      [200,App::HEADERS.merge('content-type'=>'application/x-pem-file','content-disposition'=>'attachment; filename="gate-ca.pem"'),[Certificates.ca_pem]]
    end
  end

  def host_domains
    Array(@params['domains']).flat_map { |entry| entry.to_s.split(/[\s,]+/) }.reject(&:empty?).uniq
  end

  def form_data
    if @kind == 'hosts' && @user['admin'] && @params['type'] == 'proxy' && @params['scheme'] == 'https' &&
       @params['upstream_verify'] == '0' && @params['upstream_insecure'] != '1'
      raise ArgumentError, 'Accept the certificate risk or enable verification.'
    end
    result = @record ? {'id'=>@record['id']} : {}
    FIELDS.fetch(@kind).each do |key|
      next if !@user['admin'] && Management::ADMIN_RESOURCE_FIELDS.include?(key)
      value = @params[key]
      next if (Proxy::AVAILABILITY_FIELDS.include?(key) || Proxy::ERROR_PAGE_FIELDS.include?(key)) && !@params.key?(key)
      next if %w[worker_mode worker_count quic_gso tls_session_cache native_metrics proxy_request_buffering upstream_keepalive upstream_insecure upstream_verify upstream_ca_pem admin_remember].include?(key) && !@params.key?(key)
      next if key == 'landlock_mode' && (value.nil? || Isolation.overridden?)
      result[key] = if @kind == 'hosts' && key == 'certificate_id' && !@record && (value.nil? || value == 'auto')
                      Certificates.preferred(host_domains)
                    elsif key == 'domains'
                      host_domains
                    elsif BOOLEAN.include?(key)
                      value == '1'
                    elsif key.end_with?('_ids')
                      Array(value).reject(&:empty?).map { |v| Integer(v,10) }.uniq
                    elsif NUMBERS.include?(key)
                      next if value.to_s.empty? && !key.end_with?('certificate_id')
                      value.to_s.empty? ? nil : Integer(value,10)
                    elsif key == 'trusted_proxies'
                      Array(value).flat_map { |entry| entry.to_s.split(/[\s,]+/) }.reject(&:empty?).uniq
                    elsif %w[access_log_redact_terms access_log_paths].include?(key)
                      next if value.nil?
                      raise ArgumentError unless value.is_a?(String)
                      value.lines.map(&:strip).reject(&:empty?).uniq
                    elsif key == 'entries'
                      value.to_s.split(/[\s,]+/).reject(&:empty?).uniq
                    elsif %w[offline_html maintenance_html error_html upstream_ca_pem].include?(key)
                      raise ArgumentError unless value.is_a?(String)
                      value
                    elsif key == 'locations'
                      JSON.parse(value.to_s.empty? ? '[]' : value)
                    else
                      next if value.nil?
                      value.to_s.strip
                    end
    end
    # Disabled TLS switches are omitted by the browser. Preserve any previous
    # preference and use the enabled defaults when TLS is first configured.
    if @kind == 'hosts' && !Proxy.https_enabled?(@record.to_h.merge(result))
      result.delete('http2')
      result.delete('http3')
    end
    if @kind == 'hosts' && result['type'] == 'management'
      raise Management::Forbidden unless @user['admin']
      result['force_ssl'] = true
    elsif @kind == 'hosts' && @user['admin'] && @params.key?('tuning')
      settings = @params.fetch('tuning')
      raise ArgumentError unless settings.is_a?(Hash)
      result['tuning'] = Proxy::TUNING.to_h do |name, default|
        field = settings.fetch(name, {})
        raise ArgumentError unless field.is_a?(Hash)
        value = field['value'].to_s.strip
        enabled = field['enabled'] == '1'
        value = default if !enabled && value.empty?
        [name, {'enabled'=>enabled, 'value'=>value}]
      end
    end
    if @kind == 'lists' && result['type'] == 'addresses'
      entries = Array(result['entries'])
      names = entries.count { |entry| Access.dns?(entry) }
      result['type'] = if names.zero?
                         entries.any? { |entry| entry.match?(%r{[-/]}) } ? 'network' : 'ip'
                       elsif names == entries.length
                         'dns'
                       else
                         'mixed'
                       end
    end
    if @kind == 'settings' && result.key?('management_domain')
      target = result['management_domain'].downcase
      if !target.empty? && target != @record['management_domain'].to_s.downcase && target != @req.host.downcase
        raise ArgumentError, 'Open the console at the exact hostname first, then restrict access. Leave this blank for IP access. Wildcards belong under Certificates.'
      end
      result['management_domain'] = target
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
        @secret = Totp.random
        keys << {'name'=>name,'secret'=>Store.encrypt(@secret)}
        uri = Totp.uri(@secret, name, issuer: 'YouShallNotPass')
        @qr = EnrollmentQR.svg(uri)
      end
      result['totp_keys'] = keys
      result['review_import'] = true if @user['admin'] && @params['review_import']=='1'
    end
    result
  end

  def confirm_export_password!
    raise Management::Forbidden if login_wait || auth_budget(@user['username'], 'confirmation')
    verified = limited_auth(nil) do
      fields = sealed_fields
      Identity.confirm_credentials?(@user, fields['password'], fields['code'])
    end
    raise Management::Forbidden if verified.nil?
    unless Access.attempt('admin', @ip, verified)
      auth_budget(@user['username'], 'confirmation', failed:true)
      login_delay
      raise Management::Forbidden
    end
  end

  def mutate(action)
    if (%w[users members user_lists settings locks lists].include?(@kind) && @user['admin']) ||
       (action == 'delete' && Management::RESOURCES.include?(@kind)) ||
       action == 'rollback' || (@kind == 'certificates' && (action == 'delete' || (action == 'replace' && @params['inspect'] != '1')))
      require_confirmation!
    end
    id = @record&.fetch('id')
    if action == 'delete'
      Management.delete(@kind,id,@user)
    elsif action
      raise Management::Forbidden unless @user['admin']
      case [@kind,action]
      when ['certificates','timeout']
        Certificates.change_timeout(id, @params['propagation'])
        Management.audit(@user, 'Changed DNS timeout', "certificates:#{id}")
        return redirect("/certificates/#{id}?saved=1")
      when ['certificates','renew']
        Certificates.renew(id)
        Management.audit(@user,'Requested renewal',"certificates:#{id}")
      when ['certificates','download']
        private_key = @params['include_key']=='1'
        if private_key
          confirm_export_password!
        end
        archive = Certificates.download(id,include_private_key: private_key)
        Management.audit(@user,private_key ? 'Exported certificate with private key' : 'Exported public certificate',"certificates:#{id}")
        return [200,App::HEADERS.merge('content-type'=>'application/zip',
          'content-disposition'=>"attachment; filename=certificate-#{id}.zip"),[archive]]
      when ['certificates','replace'], ['certificates','inspect']
        private_key = sealed_fields['private_key']
        private_key = nil if private_key.to_s.empty?
        chain = @params['fullchain'].to_s
        if action=='inspect' || @params['inspect']=='1'
          @inspection = Certificates.validate_import(fullchain:chain,private_key:private_key)
          return render('certificate_detail', @record['name'])
        end
        Certificates.replace(id,fullchain:chain,private_key:private_key) { Proxy.apply }
        Management.audit(@user,'Replaced certificate',"certificates:#{id}")
      when ['certificates','revoke']
        confirm_export_password!
        Certificates.revoke(id,reason:@params['reason'])
        Management.audit(@user,'Revoked certificate',"certificates:#{id}")
      when ['lists','refresh']
        raise ArgumentError, 'Only feed lists can be downloaded' unless @record['type']=='feed'
        Feeds.refresh(@record)
      when ['hosts','rollback'], ['streams','rollback']
        rev = Store.get('revisions',Integer(@params['revision']))
        raise ArgumentError, 'Revision not found' unless rev && rev['scope'] == @scope_filter
        snapshot = JSON.parse(Store.decrypt(rev['snapshot']))
        # A partial update retains omitted keys, whereas pre-Angie revisions
        # always used HTTP/1.1, even when the current host uses HTTP/3.
        if @kind == 'hosts' && snapshot['type'] == 'proxy' && !snapshot.key?('upstream_http_version')
          snapshot['upstream_http_version'] = '1.1'
        end
        if @kind == 'hosts' && snapshot['type'] == 'proxy' && !snapshot.key?('upstream_verify')
          snapshot.merge!('upstream_verify'=>false, 'upstream_tls_name'=>'', 'upstream_ca_pem'=>'')
        end
        if @kind == 'hosts' && snapshot['type'] == 'proxy'
          snapshot['upstream_insecure'] ||= false
          snapshot['upstream_host'] ||= ''
        end
        Management.save(@kind,snapshot,@user)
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
      @record = Management.save(@kind,form_data,@user) { require_confirmation!(assigned: true) }
      return render('key','Save this authenticator key') if @secret
    end
    return redirect("/user_lists/#{@parent['id']}?saved=1") if @parent
    return redirect("/user_lists/#{@record['id']}?saved=1") if @kind=='user_lists' && !action
    redirect("/#{@kind}?saved=1")
  end
end
