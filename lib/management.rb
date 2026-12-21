# frozen_string_literal: true

require_relative 'store'
require_relative 'access'
require_relative 'identity'
require_relative 'proxy'
require_relative 'directory'
require_relative 'certificates'

module Management
  extend self
  Forbidden = Class.new(StandardError)
  RESOURCES = %w[hosts streams].freeze
  KINDS = %w[hosts streams users user_lists members lists locks settings certificates].freeze
  REFERENCES = {
    'lists'=>%w[allow_ids deny_ids bypass_ids otp_bypass_ids list_ids global_ids],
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
          raise ArgumentError, "Unknown reference in #{key}" unless id.is_a?(Integer) && Store.get(target,id)
        end
      end
    end
  end

  def validate_resource!(kind, row)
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
    if kind == 'hosts'
      raise ArgumentError, 'Enter at least one domain' if Array(row['domains']).empty?
      raise ArgumentError, 'Invalid host type' unless %w[proxy redirect dead].include?(row['type'])
      raise ArgumentError, 'Locations must be an array of objects' unless row.fetch('locations',[]).is_a?(Array) && Array(row['locations']).all? { |a| a.is_a?(Hash) }
    else
      raise ArgumentError, 'Choose a timeout between 5 and 3600 seconds' unless row.fetch('timeout',30).to_i.between?(5,3600)
    end
  end

  def save(kind, input, user)
    raise Forbidden unless KINDS.include?(kind)
    Store.db.transaction(mode: :immediate) do
      old = Store.get(kind,input['id'])
      raise Forbidden unless permitted?(user,kind,old)
      raise Forbidden unless user['admin'] || RESOURCES.include?(kind)
      if !user['admin']
        %w[manager_ids advanced locations basic_credentials].each do |key|
          raise Forbidden if input.key?(key) && input[key] != old[key]
        end
      end
      row = (old || {}).merge(input)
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
        raise ArgumentError, 'Invalid source' unless %w[local ldap].include?(row['type'])
        raise ArgumentError, 'Create a new list to change the source' if old && old['type'] != row['type']
        Directory.validate!(row) if row['type']=='ldap'
        if old && old != row
          Store.all('members').each { |m| Identity.revoke(m['id']) if m['list_id'] == old['id'] }
        end
      when 'users','members'
        if kind == 'members'
          list = Store.get('user_lists',row['list_id']) or raise ArgumentError, 'Choose a user list'
          raise Forbidden if row['admin'] || (old && old['list_id'] != row['list_id'])
          if list['type']=='ldap'
            raise ArgumentError, 'Unsupported LDAP username' unless Directory::NAME.match?(row['username'].to_s)
            row.delete('password_hash')
            row['force_change'] = false
          end
        end
        raise ArgumentError, 'Password required' if row['password_hash'].to_s.empty? && list&.dig('type') != 'ldap'
        raise ArgumentError, 'Invalid username' unless row['username'].to_s.match?(/\A[^:\s\x00-\x1f]{1,128}\z/)
        if Store.all(kind).any? { |u| u['list_id']==row['list_id'] && u['id'] != row['id'] && u['username'].casecmp?(row['username']) }
          raise ArgumentError, 'Username already in use'
        end
        raise ArgumentError, 'Usernames cannot be changed' if old && old['username'] != row['username']
        Identity.revoke(old['id']) if old
      when 'lists' then Access.validate!(row)
      when 'locks' then Access.validate_lock!(row)
      when 'settings'
        raise Forbidden unless old && old['id'] == 1
        Access.validate_settings!(row)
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
      Gate.clear_leases(record['id']) if kind == 'streams'
      Proxy.apply if %w[hosts streams settings].include?(kind)
      ENV['TZ'] = record['timezone'] if kind == 'settings'
      record
    end
  end

  def delete(kind, id, user)
    raise Forbidden unless (KINDS - ['settings']).include?(kind)
    Store.db.transaction(mode: :immediate) do
      row = Store.get(kind,id) or raise ArgumentError, 'Record no longer exists'
      raise Forbidden unless user['admin'] || (kind == 'locks' && row['type'] == 'soft' && permitted?(user,kind,row))
      if REFERENCES[kind]
        (KINDS - %w[certificates locks]).each do |other|
          next unless Store.all(other).any? { |r| REFERENCES[kind].any? { |k| Array(r[k]).include?(row['id']) } }
          raise ArgumentError, "Still referenced in #{other}. Remove assignments first."
        end
      end
      Store.delete(kind,id)
      if %w[users members].include?(kind)
        admin_left! if kind == 'users'
        Identity.revoke(id)
      end
      Gate.clear_leases(id) if kind == 'streams'
      audit(user, 'Deleted', "#{kind}:#{id}")
      Proxy.apply if RESOURCES.include?(kind)
    end
    Certificates.purge(id) if kind == 'certificates'
  end
end
