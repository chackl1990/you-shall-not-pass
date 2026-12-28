# frozen_string_literal: true

require_relative 'store'
require_relative 'isolation'
require_relative 'access'
require_relative 'identity'
require_relative 'proxy'
require_relative 'certificates'

module Management
  extend self
  Forbidden = Class.new(StandardError)
  RESOURCES = %w[hosts streams].freeze
  ADMIN_RESOURCE_FIELDS = %w[manager_ids advanced locations tuning basic_credentials proxy_request_buffering upstream_keepalive domains certificate_id incoming_port auth_domain tcp udp stream_tls type upstream_verify upstream_insecure upstream_host upstream_tls_name upstream_ca_pem].freeze
  DEFAULT_SITES = %w[block 444 403 404 welcome redirect html].freeze
  KINDS = %w[hosts streams users user_lists members lists locks settings certificates].freeze
  REFERENCES = {
    'lists'=>%w[allow_ids deny_ids bypass_ids otp_bypass_ids list_ids global_ids metrics_allow_ids],
    'users'=>%w[manager_ids],
    'user_lists'=>%w[user_list_ids list_id],
    'certificates'=>%w[certificate_id management_certificate_id]
  }.freeze

  def scoped?(user, scope)
    return true if user['admin']
    kind, id = scope.to_s.split(':')
    RESOURCES.include?(kind) && Array(Store.get(kind,id)&.dig('manager_ids')).include?(user['id'])
  end

  def permitted?(user, kind, row)
    return false unless user && user['enabled']
    return true if user['admin']
    return false unless row
    return false if kind == 'hosts' && row['type'] == 'management'
    if RESOURCES.include?(kind)
      Array(row['manager_ids']).include?(user['id'])
    elsif %w[locks login_logs audit].include?(kind)
      scoped?(user, row['scope'])
    else
      false
    end
  end

  def audit(user, action, scope)
    Store.save('audit', 'at'=>Time.now.to_i, 'actor'=>user['username'], 'action'=>action, 'scope'=>scope)
  end

  def admin_left!
    return if Store.all('users').any? { |u| u['enabled'] && u['admin'] }
    raise ArgumentError, 'Keep at least one active administrator.'
  end

  def validate_refs!(row)
    REFERENCES.each do |target, keys|
      keys.each do |key|
        Array(row[key]).each do |id|
          reference = id.is_a?(Integer) && Store.get(target,id)
          raise ArgumentError, "Unknown reference in #{key}" unless reference
          if target == 'certificates' && %w[revoking revoked revoke_failed awaiting_upload].include?(reference['status'])
            raise ArgumentError, 'Choose an available certificate'
          end
        end
      end
    end
  end

  def validate_resource!(kind, row)
    AccessURL.mode(row)
    raise ArgumentError, 'Choose a login method' unless %w[none basic gui gui_totp totp].include?(row.fetch('login','none'))
    raise ArgumentError, 'Unknown rule' unless %w[allow deny].include?(row.fetch('default_rule','allow')) &&
      %w[allow deny].include?(row.fetch('conflict','deny')) && %w[and or].include?(row.fetch('logic','and'))
    if row['enabled'] && row['login'] == 'totp' && Array(row['totp_keys']).empty?
      raise ArgumentError, 'Add a named TOTP key first.'
    end
    Array(row['otp_bypass_ids']).each do |id|
      raise ArgumentError, 'OTP exemptions require a static IP or network list' unless %w[ip network].include?(Store.get('lists',id)['type'])
    end
    if row.keys.intersect?(%w[user_ids group_ids totp_user_ids basic_credentials])
      raise ArgumentError, 'Select application user lists before enabling this legacy assignment.'
    end
    if row['enabled'] && row['migration_blocked']
      raise ArgumentError, 'Complete the import review before enabling this service.'
    end
    if row['enabled'] && !import_tls_ready?(kind, row)
      raise ArgumentError, 'Assign a valid certificate covering the imported service.'
    end
    if kind == 'hosts'
      Proxy.validate_error_page!(row) unless row['type'] == 'management'
      Proxy.validate_tuning!(row['tuning']) if row.key?('tuning')
      Proxy.port(row.fetch('acme_port', 80)) if row['acme_passthrough']
      LocationPolicy.validate!(row)
      Proxy.validate_keepalive!(row) if row['type'] == 'proxy'
      Proxy.upstream_version(row) if row['type'] == 'proxy'
      Proxy.validate_availability!(row) if row['type'] == 'proxy'
      raise ArgumentError, 'Enter at least one domain' if Array(row['domains']).empty?
      raise ArgumentError, 'Invalid host type' unless %w[proxy redirect dead management].include?(row['type'])
      Proxy.validate_console!(row) if row['type'] == 'management'
      raise ArgumentError, 'Locations must be an array of objects' unless row.fetch('locations',[]).is_a?(Array) && Array(row['locations']).all? { |a| a.is_a?(Hash) }
    else
      {'connection_limit'=>1..352,'client_connection_limit'=>1..352}.each do |key, range|
        raise ArgumentError, "Invalid #{key}" if row.key?(key) && !(row[key].is_a?(Integer) && range.cover?(row[key]))
      end
      raise ArgumentError, 'Choose a stream connection mode' unless Gate::CONNECTION_MODES.key?(Gate.connection_mode(row))
      raise ArgumentError, 'Choose a timeout between 5 and 3600 seconds' unless row.fetch('timeout',30).to_i.between?(5,3600)
    end
  end

  # Keep the source ID so removing the Cloudflare restriction restores the
  # hostname requirement. Batch assignment always requires full coverage.
  def import_tls_ready?(kind, row)
    return true unless row['npm_certificate_id']
    id = row['certificate_id']
    if kind == 'hosts' && row['cloudflare_only'] == true
      return true if id.nil?
      return Store.get('certificates',id)&.dig('status') == 'ready' &&
             Certificates.valid_server_certificate?(id, names: nil)
    end
    suitable_certificate?(row, id)
  end

  def suitable_certificate?(row, id)
    return false unless id && Store.get('certificates',id)&.dig('status') == 'ready'
    names = row['domains'] || [row['auth_domain']].compact.reject(&:empty?)
    names.all? { |name| Certificates.covers?(id, name.partition('/').first) }
  end

  def change_transaction(kind)
    Store.db.transaction(mode: :immediate) do
      # Proxy.apply recovers rejected candidates itself. If a later SQL
      # rollback undoes a successful install, restore the committed TLS
      # sockets before releasing the pause registered by Store.save/delete.
      activated = false
      if kind == 'streams'
        Store.db.after_rollback(savepoint: true) do
          Store.db.transaction(mode: :immediate) { Proxy.apply(reuse: true) } if activated
        rescue StandardError => e
          # Never substitute another route for a missing versioned socket.
          warn "Stream rollback requires an Angie reload (#{e.class})"
        end
      end
      yield.tap { activated = true }
    end
  end
  private :change_transaction

  # New fields require confirmation by default. Names and log preferences
  # alone cannot alter the service's routing or authorization policy.
  ROUTINE_FIELDS = %w[id name description persist_access_log access_log_url access_log_paths].freeze
  PROXY_ONLY = (%w[upstream_http_version upstream_keepalive proxy_request_buffering upstream_verify upstream_insecure upstream_host upstream_tls_name upstream_ca_pem] + Proxy::AVAILABILITY_FIELDS).freeze
  def sensitive_resource_change?(old, input)
    return true unless old
    # Inactive controls on non-proxy hosts are discarded by save below.
    inactive = %w[dead redirect management].include?(old['type']) && input.fetch('type',old['type']) == old['type']
    input.any? do |key, value|
      next false if key == 'upstream_insecure' && value == false && !old[key]
      next false if key == 'upstream_host' && value == '' && old[key].nil?
      !ROUTINE_FIELDS.include?(key) && old[key] != value && !(inactive && PROXY_ONLY.include?(key))
    end
  end

  def save(kind, input, user)
    raise Forbidden unless KINDS.include?(kind)
    change_transaction(kind) do
      old = Store.get(kind,input['id'])
      raise Forbidden unless permitted?(user,kind,old)
      raise Forbidden unless user['admin'] || RESOURCES.include?(kind)
      if !user['admin']
        ADMIN_RESOURCE_FIELDS.each do |key|
          raise Forbidden if input.key?(key) && input[key] != old[key]
        end
      end
      yield if block_given? && RESOURCES.include?(kind) && sensitive_resource_change?(old, input)
      review = input.delete('review_import')
      raise Forbidden if review && !user['admin']
      row = (old || {}).merge(input)
      if kind == 'hosts'
        # A partial HTTP/2 opt-out also turns off QUIC. Explicit HTTP/3 wins.
        row['http3'] = false if input['http2'] == false && !input.key?('http3')
        row['http2'] = true if row.fetch('http3', true) && row['http2'] == false
        row['upstream_verify'] = true if !old && !row.key?('upstream_verify')
        raise ArgumentError, 'Invalid upstream certificate verification setting' if row.key?('upstream_verify') && ![true,false].include?(row['upstream_verify'])
        if row.key?('upstream_insecure') && ![true,false].include?(row['upstream_insecure'])
          raise ArgumentError, 'Invalid upstream exception'
        end
        row.delete('upstream_insecure') if row['upstream_verify'] || row['scheme'] != 'https'
        if row['type'] != 'proxy'
          PROXY_ONLY.each { |key| row.delete(key) }
        elsif !input.key?('upstream_http_version') && !Proxy.upstream_tls?(row) && row.key?('upstream_http_version')
          # Partial edits can remove TLS without resubmitting the selector.
          # Explicitly requesting an incompatible protocol still fails validation.
          row['upstream_http_version'] = '1.1'
        end
      end
      if kind == 'hosts' && row['type'] == 'management'
        Proxy::ERROR_PAGE_FIELDS.each { |key| row.delete(key) }
        raise Forbidden unless user['admin']
        row['force_ssl'] = true
        # A console host has a fixed internal destination. Discard inactive
        # proxy fields when converting an existing host in the editor.
        %w[target scheme port websockets cache proxy_redirect proxy_buffering proxy_request_buffering upstream_keepalive tuning
           acme_passthrough acme_port forward_auth persist_access_log access_log_url access_log_paths
           redirect_url redirect_code preserve_path].each { |key| row.delete(key) }
      end
      if old && old['npm_origin'] && RESOURCES.include?(kind)
        # Review can only be cleared explicitly in an administrator's editor.
        row['migration_blocked'] = old['migration_blocked'] || row['migration_blocked']
        if review && row['migration_blocked']
          unless import_tls_ready?(kind, row)
            raise ArgumentError, 'Assign a valid certificate before completing the import review.'
          end
          row['migration_blocked'] = false
          row['npm_reviewed_at'] = Time.now.to_i
          audit(user, 'Reviewed NPM import', "#{kind}:#{old['id']}")
        end
      end
      if old && old['api_acl_id'] && !input.key?('api_acl_id') && kind=='hosts'
        fields = LocationPolicy::DEFAULTS.keys + ['type']
        row['api_acl_id'] = nil if fields.any? { |key| old[key] != row[key] }
      end
      RamEvents.normalize(row) if %w[settings hosts].include?(kind)
      validate_refs!(row)
      case kind
      when 'hosts', 'streams'
        validate_resource!(kind,row)
        if old
          Store.save('revisions','scope'=>"#{kind}:#{old['id']}",'at'=>Time.now.to_i,
                                 'snapshot'=>Store.encrypt(JSON.generate(old)))
        end
      when 'user_lists'
        raise ArgumentError, 'A list name is required' if row['name'].to_s.strip.empty?
        row['type'] = 'local' unless row.key?('type')
        raise ArgumentError, 'Only local user lists are supported' unless row['type'] == 'local'
        raise ArgumentError, 'Create a new list to change the source' if old && old['type'] != row['type']
        if old && old != row
          Store.all('members').each { |m| Identity.revoke(m['id']) if m['list_id'] == old['id'] }
        end
      when 'users','members'
        if old && old['npm_reset_required']
          row['npm_reset_required'] = input['password_hash'].to_s.empty? || input['password_hash'] == old['password_hash']
          if row['enabled'] && row['npm_reset_required']
            raise ArgumentError, 'Reset the imported password before enabling this account.'
          end
        end
        if kind == 'members'
          list = Store.get('user_lists',row['list_id']) or raise ArgumentError, 'Choose a user list'
          raise Forbidden if row['admin'] || (old && old['list_id'] != row['list_id'])
          raise ArgumentError, 'Choose a local user list' unless list['type'] == 'local'
        end
        raise ArgumentError, 'Password required' if row['password_hash'].to_s.empty?
        raise ArgumentError, 'Invalid username' unless row['username'].to_s.match?(/\A[^:\s\x00-\x1f]{1,128}\z/)
        if Store.all(kind).any? { |u| u['list_id']==row['list_id'] && u['id'] != row['id'] && u['username'].casecmp?(row['username']) }
          raise ArgumentError, 'Username already in use'
        end
        raise ArgumentError, 'Usernames cannot be changed' if old && old['username'] != row['username']
        Identity.revoke(old['id']) if old
      when 'lists'
        Access.validate!(row)
        if old && !Access.metrics_list?(row) && Array(Store.settings['metrics_allow_ids']).include?(old['id'])
          raise ArgumentError, 'Remove this list from Monitoring before changing it to a non-IP list.'
        end
      when 'locks' then Access.validate_lock!(row)
      when 'settings'
        raise Forbidden unless old && old['id'] == 1
        mode = Isolation.validate(row.delete('landlock_mode')) if row.key?('landlock_mode')
        raise ArgumentError, 'Landlock mode is set by the container.' if mode && Isolation.overridden?
        delay = row.fetch('login_delay', 5)
        raise ArgumentError, 'Login delay must be 2–60 seconds.' unless delay.is_a?(Integer) && (2..60).cover?(delay)
        raise ArgumentError, 'Choose 444 or 403 for blocked connections.' unless %w[444 403].include?(row.fetch('blocked_response', '444'))
        raise ArgumentError, 'Choose a response for unmatched requests.' unless DEFAULT_SITES.include?(row.fetch('default_site', 'block'))
        Proxy.validate_error_page!(row, global: true)
        Proxy.performance_settings!(row)
        Access.validate_settings!(row)
        AccessURL.markers(row)
        if row.values_at('geoip_source', 'geoip_url') != old.values_at('geoip_source', 'geoip_url')
          Feeds.source('geoip').update(refresh_at: 0)
        end
        zone = row['timezone'].to_s
        unless zone.match?(%r{\A[a-zA-Z0-9_+-]+(?:/[a-zA-Z0-9_+-]+)*\z}) && File.file?("/usr/share/zoneinfo/#{zone}")
          raise ArgumentError, 'Choose an IANA time zone'
        end
        Proxy.host(row['management_domain']) unless row['management_domain'].to_s.empty?
      when 'certificates' then raise Forbidden
      end
      record = Store.save(kind,row)
      admin_left! if kind == 'users'
      scope = "#{kind}:#{record['id']}"
      audit(user, old ? 'Updated' : 'Created', scope)
      Gate.clear_leases(record['id']) if kind == 'streams' && old && Gate.grants_changed?(old, record)
      Proxy.apply if %w[hosts streams settings].include?(kind)
      if kind == 'settings'
        ENV['TZ'] = record['timezone']
        Store.db.after_commit { Isolation.save(mode, Store.data) } if mode && mode != Isolation.requested
        Store.db.after_commit { Monitoring.configure } if defined?(Monitoring)
      end
      record
    end
  end

  def delete(kind, id, user, acl_id: nil)
    raise Forbidden unless (KINDS - ['settings']).include?(kind)
    change_transaction(kind) do
      row = Store.get(kind,id) or raise ArgumentError, 'Record no longer exists'
      raise Forbidden unless user['admin'] || (kind == 'locks' && row['type'] == 'soft' && permitted?(user,kind,row))
      raise ArgumentError, 'Certificate revocation is in progress.' if kind == 'certificates' && row['status']=='revoking'
      if %w[lists user_lists].include?(kind)
        in_acl = Store.all('api_acls').any? do |acl|
          acl['id'] != acl_id && (acl['list_id'] == row['id'] || acl.fetch('networks',{}).value?(row['id']))
        end
        raise ArgumentError, 'Remove the associated NPM access list first.' if in_acl
      end
      if REFERENCES[kind]
        (KINDS - %w[certificates locks]).each do |other|
          used = Store.all(other).any? do |r|
            sources = [r] + Array(r['locations']).filter_map { |loc| loc['access'] }
            sources.any? { |item| REFERENCES[kind].any? { |k| Array(item[k]).include?(row['id']) } }
          end
          next unless used
          raise ArgumentError, "Still referenced in #{other}. Remove assignments first."
        end
      end
      Certificates.purge(id) if kind == 'certificates'
      audit(user, 'Deleted', "#{kind}:#{id}")
      Store.delete(kind,id)
      if %w[users members].include?(kind)
        admin_left! if kind == 'users'
        Identity.revoke(id)
      end
      Gate.clear_leases(id) if kind == 'streams'
      Proxy.apply if RESOURCES.include?(kind)
    end
  end
end
