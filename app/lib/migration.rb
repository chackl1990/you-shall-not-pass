# frozen_string_literal: true

require 'sqlite3'
require 'json'
require 'ipaddr'
require 'digest'
require 'securerandom'
require 'time'
require_relative 'store'
require_relative 'ram_events'
require_relative 'identity'
require_relative 'certificates'

# Import a *snapshot* of NPM's SQLite and PEM files. The source remains read-only.
# Only a secret-free report crosses the controller boundary.
class Migration
  TABLES = %w[proxy_host redirection_host dead_host stream access_list access_list_client
              access_list_auth user user_permission auth certificate setting migrations].freeze

  # Shared with the NPM API adapter. The converter does not use a snapshot.
  def self.converted_rules(rows) = allocate.send(:converted_rules, rows)

  def self.covers_name?(patterns, name)
    name = name.to_s.downcase.delete_suffix('.')
    Array(patterns).any? do |pattern|
      pattern = pattern.to_s.downcase.delete_suffix('.')
      pattern == name || (pattern.start_with?('*.') && name.count('.') == pattern.count('.') &&
                          name.end_with?(pattern.delete_prefix('*')))
    end
  end

  def self.available?
    File.directory?(ENV.fetch('NPM_DIR', '/migration'))
  end

  def self.preview
    new(false).run
  end

  def self.import(reviewed_snapshot = nil)
    new(true).run(reviewed_snapshot)
  end

  def initialize(write)
    @write = write
    @root = File.realpath(ENV.fetch('NPM_DIR', '/migration'))
    @created_certs = []
    @items, @warnings, @counts = [], [], Hash.new(0)
    @simulated_id = 0
  rescue SystemCallError
    raise ArgumentError, 'Mount the NPM snapshot read-only at /migration'
  end

  def run(reviewed_snapshot = nil)
    paths = %w[data/database.sqlite database.sqlite].filter_map { |path| source_file(path) }.uniq
    raise ArgumentError, 'Mount one database.sqlite under /migration or /migration/data.' unless paths.size == 1
    file = paths.first

    @fingerprint = Digest::SHA256.file(file).hexdigest
    if reviewed_snapshot && reviewed_snapshot.to_s.split('.').first != @fingerprint
      raise ArgumentError, 'The SQLite snapshot changed. Preview it again before importing.'
    end
    rows = read_database(file)
    @schema = rows['migrations'].last&.fetch('name', nil) || 'legacy or unknown'
    @inventory = {}
    @plans = {}
    @service_rows = []
    @domain_names = {}
    @cert_files = {}
    rows['certificate'].each do |cert|
      number = Integer(cert.fetch('id'))
      dir = cert['provider'] == 'letsencrypt' ? "letsencrypt/live/npm-#{number}" : "data/custom_ssl/npm-#{number}"
      @cert_files[number] = %w[fullchain.pem privkey.pem].map { |file_name| source_file("#{dir}/#{file_name}") }
    end
    @bundle = bundle_digest
    if reviewed_snapshot && reviewed_snapshot != snapshot_token
      raise ArgumentError, 'Certificate files changed. Preview the snapshot again.'
    end
    raise ArgumentError, 'Source changed during read' unless Digest::SHA256.file(file).hexdigest == @fingerprint
    Store.db.transaction(mode: @write ? :immediate : :deferred) do
      duplicate = Store.all('imports').any? { |record| record['snapshot'].to_s.split('.').first == @fingerprint }
      if duplicate
        raise ArgumentError, 'This SQLite snapshot has already been imported' if @write
        @warnings << 'This snapshot has already been imported.'
      end
      @warnings << 'All imported hosts, streams and management users start disabled. Review permissions and HTTPS before enabling.'
      @names = Store.all('users').map { |u| u['username'].downcase }
      @domains = Store.all('hosts').flat_map { |h| h['domains'] }.map { |d| d.partition('/').first } + Store.all('streams').map { |s| s['auth_domain'] }
      @ports = Store.all('streams').map { |s| s['incoming_port'] }
      @domains << Store.settings['management_domain']
      import_certificates(rows['certificate'])
      import_lists(rows)
      import_management(rows)
      %w[proxy_host redirection_host dead_host stream].each do |table|
        rows[table].each { |row| import_host(table, row) }
      end
      import_audit(file)
      default = rows['setting'].find { |entry| entry['id'] == 'default-site' }&.dig('value')
      @default = { 'congratulations'=>'welcome', '404'=>'404', '444'=>'444' }[default]
      @warnings << 'Review the source default site before applying it.' if default
      @warnings << 'Recreate custom redirects or HTML in Settings.' if default && !@default
      @warnings << 'Old NPM signing keys, sessions and API tokens are never imported.' if source_file('data/keys.json') || source_file('keys.json')
      raise ArgumentError, 'Certificate files changed during import.' if @bundle != bundle_digest
      raise ArgumentError, 'Source changed during migration' unless Digest::SHA256.file(file).hexdigest == @fingerprint
      report = {'schema' => @schema, 'snapshot' => snapshot_token, 'counts' => @counts,
                'default_site'=>@default, 'inventory'=>@inventory.values, 'services'=>@service_rows, 'duplicate'=>duplicate,
                'warnings' => @warnings.uniq, 'items' => @items}
      if @write
        report['name'] = "NPM #{Time.now.utc.iso8601}"
        report = Store.save('imports', report)
      end
      report
    end
  rescue StandardError => e
    @created_certs.each { |id| Certificates.purge(id) }
    raise e.wrapped_exception if e.is_a?(Sequel::DatabaseError) && e.wrapped_exception.is_a?(ArgumentError)
    raise
  end

  private

  def snapshot_token = "#{@fingerprint}.#{@bundle}"

  def bundle_digest
    digest = Digest::SHA256.new
    @cert_files.each do |id, paths|
      digest << id.to_s << ':'
      paths.each { |p| digest << (p ? Digest::SHA256.file(p).hexdigest : '-') << ':' }
    end
    digest.hexdigest
  end

  def source_file(relative)
    file = File.realpath(File.join(@root, relative))
    return unless file.start_with?("#{@root}/") && File.file?(file)
    file
  rescue Errno::ENOENT, Errno::EACCES, Errno::ELOOP
    nil
  end

  def read_database(file)
    if File.exist?("#{file}-wal") && File.size?("#{file}-wal")
      raise ArgumentError, 'Create a consistent SQLite backup first. A WAL file is present.'
    end
    db = SQLite3::Database.new(file, readonly: true)
    db.execute('PRAGMA trusted_schema = OFF')
    db.execute('PRAGMA query_only = ON')
    raise ArgumentError, 'SQLite integrity check failed.' unless db.get_first_value('PRAGMA quick_check') == 'ok'
    db.results_as_hash = true
    available = db.execute("SELECT name FROM sqlite_schema WHERE type = 'table' AND sql LIKE 'CREATE TABLE %'").map { |r| r['name'] }
    raise ArgumentError, 'Missing NPM proxy_host table' unless available.include?('proxy_host')
    # Never materialize DNS secrets, historic audit details or unrelated keys.
    columns = {
      'certificate'=>%w[id provider nice_name domain_names expires_on is_deleted],
      'setting'=>%w[id value], 'access_list_auth'=>%w[id username password access_list_id is_deleted]
    }
    if available.include?('access_list') && !available.include?('access_list_auth')
      raise ArgumentError, 'Incomplete NPM access list tables'
    end
    TABLES.to_h do |name|
      records = []
      if available.include?(name)
        existing = db.execute(%(PRAGMA table_info("#{name}"))).map { |r| r['name'] }
        fields = columns[name] ? (columns[name] & existing).join(',') : '*'
        if name == 'certificate' && existing.include?('meta')
          fields += ", CASE WHEN json_valid(meta) THEN json_extract(meta, '$.dns_provider') END AS dns_provider"
        end
        records = db.execute(%(SELECT #{fields} FROM "#{name}" ORDER BY id))
      end
      [name, records.reject { |row| yes?(row['is_deleted']) }]
    end
  rescue SQLite3::Exception
    raise ArgumentError, 'Cannot read this NPM SQLite schema. Check the snapshot and file permissions.'
  ensure
    db&.close
  end

  def yes?(value)
    [true, 1, '1'].include?(value)
  end

  def parsed(value, fallback)
    return fallback if value.nil? || value == ''
    result = JSON.parse(value)
    raise ArgumentError, 'Unexpected NPM JSON value' unless result.is_a?(fallback.class)
    result
  rescue JSON::ParserError
    raise ArgumentError, 'Malformed JSON in NPM database'
  end

  def save(kind, data)
    @counts[kind] += 1
    @items << "#{kind} · #{data['name']}"
    return Store.save(kind, data).fetch('id') if @write
    @simulated_id -= 1
  end

  def import_certificates(certs)
    @certificates = {}
    certs.each do |cert|
      id = Integer(cert.fetch('id'))
      le = cert['provider'] == 'letsencrypt'
      domains = parsed(cert['domain_names'], [])
      @domain_names[id] = domains
      name = cert['nice_name'].to_s.empty? ? "NPM certificate #{id}" : cert['nice_name']
      provider = cert['dns_provider'].to_s
      provider = nil unless provider.match?(/\A[a-z0-9-]{1,60}\z/)
      info = @inventory[id] = { 'number'=>id, 'name'=>name, 'domains'=>domains,
        'provider'=>le ? 'acme' : 'import', 'dns_provider'=>provider, 'references'=>0,
        'expiry'=>cert['expires_on'].to_s[/\A\d{4}-\d{2}-\d{2}/], 'available'=>false }
      pem, key = @cert_files.fetch(id)
      if pem && key
        begin
          raise ArgumentError if File.size(pem)>1_048_576 || File.size(key)>131_072
          fullchain, private_key = File.read(pem), File.read(key)
          Certificates.validate_import(fullchain: fullchain, private_key: private_key, domains: domains)
          if @write
            issued = Certificates.issue('name'=>name, 'domains'=>domains, 'type'=>'import',
                                        'fullchain'=>fullchain, 'private_key'=>private_key)
            @certificates[id] = issued.fetch('id')
            @created_certs << issued.fetch('id')
          else
            @certificates[id] = -id
          end
          info['available'] = true
          @items << "certificates · #{name}"
          @counts['certificates'] += 1
          @warnings << "Certificate ##{id} requires a new ACME renewal configuration." if le
        rescue ArgumentError
          @warnings << "Certificate ##{id} rejected. Check expiry, names and key pair."
        end
      else
        @warnings << "Certificate ##{id} missing. Attach a valid certificate before activating its services."
      end
      next if info['available'] && !le
      @plans[id] = save('certificate_plans', info.except('references').merge('source'=>@fingerprint))
      info['plan_id'] = @plans[id] if @write
    end
  end

  # Only import scalar action metadata. NPM audit payloads may contain secrets.
  def import_audit(file)
    db = SQLite3::Database.new(file, readonly: true)
    db.execute('PRAGMA trusted_schema = OFF')
    return unless db.get_first_value("SELECT 1 FROM sqlite_schema WHERE name='audit_log' AND type='table' AND sql LIKE 'CREATE TABLE %'")
    count = 0
    db.execute('SELECT id, created_on, user_id, action, object_type, object_id FROM audit_log ORDER BY id') do |id, at, uid, action, kind, object|
      stamp = Time.strptime(at.to_s, '%Y-%m-%d %H:%M:%S').to_i rescue nil
      unless stamp
        @warnings << 'Skipped audit events with unknown timestamp format.'
        next
      end
      count += 1
      next unless @write
      Store.save('audit', 'at' => stamp, 'scope' => 'admin', 'actor' => "NPM user ##{uid.to_i}",
                 'action' => "NPM #{action} #{kind} ##{object.to_i}", 'npm_audit_id' => id)
    end
    return if count.zero?
    @counts['audit'] = count
    @warnings << 'Source audit times use local time. Verify the configured container time zone matches NPM.'
  ensure
    db&.close
  end

  def import_management(rows)
    permissions = rows['user_permission'].to_h { |row| [row['user_id'], row] }
    passwords = rows['auth'].select { |row| row['type'] == 'password' }.to_h { |r| [r['user_id'], r] }
    rows['user'].each do |row|
      username = row['email'].to_s.strip
      if username.empty? || @names.include?(username.downcase)
        @warnings << "Username conflict for NPM account ##{row['id']}. Assign a new name before enabling."
        username = "npm-user-#{row['id']}"
        username += '-imported' while @names.include?(username.downcase)
      end
      @names << username.downcase
      auth = passwords[row['id']] || {}
      meta = parsed(auth['meta'], {})
      totp = yes?(meta['totp_enabled'])
      secret = meta['totp_secret'] if totp
      secret = nil unless secret.to_s.match?(/\A[A-Z2-7]{8,128}\z/i)
      hash = auth['secret'].to_s
      needs_reset = false
      unless hash.match?(/\A\$2[aby]\$(?:0[4-9]|1[0-4])\$[.\/A-Za-z0-9]{53}\z/)
        @warnings << "NPM account ##{row['id']} needs a password reset."
        needs_reset = true
        hash = @write ? Identity.password_hash(SecureRandom.hex(32)) : ''
      end
      @warnings << "NPM account ##{row['id']} needs TOTP re-enrollment." if totp && !secret
      save('users', 'username' => username, 'email' => row['email'], 'name' => row['name'] || username,
                    'enabled' => false, 'admin' => false, 'force_change' => false, 'password_hash' => hash,
                    'totp_required' => totp, 'totp_secret' => (@write && secret ? Store.encrypt(secret) : nil),
                    'npm_reset_required'=>needs_reset, 'npm_user_id' => row['id'], 'npm_roles' => parsed(row['roles'], []),
                    'npm_permissions' => (permissions[row['id']] || {}).except('meta'))
    end
  end

  def import_lists(rows)
    @lists, @seen = {}, {}
    accounts = rows['access_list_auth'].group_by { |row| row['access_list_id'] }
    clients = rows['access_list_client'].group_by { |row| row['access_list_id'] }
    rows['access_list'].each do |row|
      id, name = row.values_at('id', 'name')
      auth = accounts.fetch(id, [])
      rules = clients.fetch(id, [])
      list = {'login' => auth.empty? ? 'none' : 'basic', 'forward_auth' => auth.empty? || yes?(row['pass_auth']),
              'user_list_ids' => [], 'default_rule' => rules.empty? ? 'allow' : 'deny',
              'logic' => (!auth.empty? && !rules.empty? && yes?(row['satisfy_any'])) ? 'or' : 'and'}
      credentials(list, auth, id, name) unless auth.empty?
      unless rules.empty?
        converted_rules(rules).each do |mode, entries|
          next if entries.empty?
          lid = save('lists', 'name' => "#{name} · #{mode}", 'type' => 'network', 'enabled' => true,
                              'entries' => entries, 'list_ids' => [])
          list["#{mode}_ids"] = [lid]
        end
      end
      unless list['invalid'] || (auth.empty? && rules.empty?)
        networks = {}
        %w[allow deny].each do |directive|
          lid = Array(list["#{directive}_ids"]).first
          networks[directive] = lid if lid
        end
        list['api_acl_id'] = save('api_acls','name'=>name,'pass_auth'=>yes?(row['pass_auth']),
          'satisfy_any'=>yes?(row['satisfy_any']),'networks'=>networks,'entries'=>converted_rules(rules),
          'clients'=>rules.map { |r| r.slice('directive','address') },'has_items'=>!auth.empty?,
          'list_id'=>list['user_list_ids'].first)
      end
      @lists[id] = list
    end
  end

  # Application credentials never become management users. A shared NPM list
  # stays shared between hosts, but each distinct list owns its own accounts.
  def credentials(list, accounts, list_id, label)
    seen_here = {}
    members = []
    accounts.each do |row|
      name, password = row.values_at('username', 'password')
      if !name.is_a?(String) || !name.match?(/\A[^:\s\x00-\x1f]{1,128}\z/) ||
         !password.is_a?(String) || !password.bytesize.between?(1, 512)
        @warnings << "Invalid Basic account in list ##{list_id}. List blocked until reviewed."
        list['invalid'] = true
        next
      end
      if seen_here.key?(name.downcase)
        @warnings << "Duplicate Basic user in list ##{list_id}. List blocked pending review."
        list['invalid'] = true
        next
      end
      seen_here[name.downcase] = true
      if @seen.key?(name) && @seen[name] != password
        @warnings << "Basic credential conflict for #{name}. Different passwords retained per access list."
      end
      @warnings << "Basic password for #{name} is below the 10-character minimum. Rotate after migration." if password.length < 10
      @seen[name] = password
      placeholder = password.length <= 3 && password.chars.uniq.size == 1
      if placeholder
        @warnings << "Basic member #{name} in list ##{list_id} has a possible placeholder. Account disabled until password reset."
      end
      members << [name, password, placeholder]
    end
    id = save('user_lists', 'name' => label, 'type' => 'local', 'enabled' => !list['invalid'],
                             'npm_access_list_id' => list_id)
    list['user_list_ids'] = [id]
    members.each do |name, password, placeholder|
      source = placeholder ? SecureRandom.hex(32) : password
      hash = @write ? Argon2::Password.create(source, t_cost: 3, m_cost: 15, p_cost: 1) : ''
      save('members', 'list_id' => id, 'username' => name, 'name' => name, 'email' => '',
                      'enabled'=>!placeholder, 'npm_reset_required'=>placeholder,
                      'force_change' => false, 'totp_required' => false,
                      'password_hash' => hash)
    end
  end

  # Nginx evaluates ACL directives in order. Subtract already decided intervals
  # so that allow and deny lists are disjoint even when the source has overlaps.
  def converted_rules(rows)
    # Nginx checks mapped peers against IPv4 directives. Do not turn a
    # mapped IPv6 rule into a new IPv4 grant when normalizing the endpoints.
    mapped = IPAddr.new('::ffff:0:0/96').to_range
    decided = {Socket::AF_INET => [], Socket::AF_INET6 => [[mapped.begin.to_i, mapped.end.to_i]]}
    by_action = {'allow' => [], 'deny' => []}
    rows.each do |row|
      action = by_action.fetch(row['directive']) { raise ArgumentError, 'Invalid NPM access directive' }
      value = row['address']
      values = value == 'all' ? %w[0.0.0.0/0 ::/0] : [value]
      values.each do |cidr|
        ip = IPAddr.new(cidr)
        family = ip.family
        range = ip.to_range
        start, stop = range.begin.to_i, range.end.to_i
        remaining = [[start, stop]]
        decided.fetch(family).each do |left, right|
          remaining = remaining.flat_map do |a, b|
            next [[a, b]] if b < left || a > right
            [[a, left - 1], [right + 1, b]].select { |x, y| x <= y }
          end
          break if remaining.empty?
        end
        decided.fetch(family).concat(remaining)
        remaining.each do |a, b|
          first = IPAddr.new(a, family).to_s
          action << (a == b ? first : "#{first}-#{IPAddr.new(b, family)}")
        end
      end
    end
    by_action
  rescue IPAddr::Error
    raise ArgumentError, 'Invalid IP or network in NPM access list'
  end

  def import_host(table, row)
    stream = table == 'stream'
    origin = "#{table} ##{row['id']}"
    data = {'enabled' => false, 'login' => 'none', 'manager_ids' => [], 'user_list_ids' => [], 'otp_bypass_ids' => [], 'bypass_ids'=>[],
            'allow_ids' => [], 'deny_ids' => [], 'default_rule' => 'allow', 'conflict' => 'deny',
            'logic' => 'and', 'npm_origin' => origin, 'npm_enabled' => yes?(row['enabled']),
            'npm_owner_user_id' => row['owner_user_id']}
    blocked = false
    data['npm_snapshot'] = @fingerprint
    data['npm_id'] = row['id']
    data['npm_review_reasons'] = []
    if stream
      port = row.fetch('incoming_port')
      @warnings << "#{origin} port #{port} conflicts with an existing stream." if @ports.include?(port)
      @ports << port
      data.merge!('name' => "Stream #{port}", 'incoming_port' => port, 'timeout' => 30,
                  'target' => row['forwarding_host'] || row['forward_ip'], 'port' => row['forwarding_port'],
                  'tcp' => yes?(row['tcp_forwarding']), 'udp' => yes?(row['udp_forwarding']))
    else
      domains = parsed(row['domain_names'], [])
      @warnings << "#{origin} domain conflict with existing service." unless (@domains & domains).empty?
      @domains.concat(domains)
      data['forward_auth'] = true
      data.merge!('name' => domains.first || origin, 'domains' => domains, 'advanced' => row['advanced_config'].to_s,
                  'force_ssl' => yes?(row['ssl_forced']), 'http2' => yes?(row['http2_support']),
                  'hsts' => yes?(row['hsts_enabled']), 'hsts_subdomains' => yes?(row['hsts_subdomains']),
                  'cache' => yes?(row['caching_enabled']), 'block_exploits' => yes?(row['block_exploits']))
      case table
      when 'proxy_host'
        locations = parsed(row['locations'], []).map do |loc|
          result = proxy_fields(loc).merge('path' => loc.fetch('path'))
          location_acl = loc['access_list_id'].to_i
          if location_acl.positive? && location_acl != row['access_list_id'].to_i
            result['npm_access_list_id'] = location_acl
            policy = @lists[location_acl]
            if policy && !policy['invalid']
              result['access'] = policy.merge('conflict'=>'deny', 'allow_ids'=>policy.fetch('allow_ids',[]),
                  'deny_ids'=>policy.fetch('deny_ids',[]))
              @warnings << "#{origin} overrides ACL with list ##{location_acl} at a custom location. Review the assignment."
              data['npm_review_reasons'] << 'Location access override'
            else
              result['access'] = {'blocked'=>true}
              @warnings << "#{origin} overrides ACL with unresolved list ##{location_acl}. Location blocked."
              data['npm_review_reasons'] << 'Unresolved location access'
              blocked = true
            end
          end
          result
        end
        data.merge!(proxy_fields(row)).merge!('type' => 'proxy', 'locations' => locations,
                                             'websockets' => yes?(row['allow_websocket_upgrade']))
        @warnings << "#{origin} forwarded protocol requires manual review." if yes?(row['trust_forwarded_proto'])
      when 'redirection_host'
        scheme = row['forward_scheme']
        scheme = '$scheme' if scheme.nil? || scheme == 'auto'
        raise ArgumentError, 'Invalid NPM redirect scheme' unless %w[http https $scheme].include?(scheme)
        data.merge!('type' => 'redirect', 'redirect_url' => "#{scheme}://#{row['forward_domain_name']}",
                    'redirect_code' => row['forward_http_code'] || 302, 'preserve_path' => yes?(row['preserve_path']))
      when 'dead_host'
        data['type'] = 'dead'
      end
      if data['advanced'] != '' || Array(data['locations']).any? { |l| l['advanced'] != '' }
        @warnings << "#{origin} contains raw Nginx directives. Review manually before activation."
        data['npm_review_reasons'] << 'Custom Nginx directives'
        snippets = [data['advanced'], *Array(data['locations']).map { |r| r['advanced'] }].join("\n")
        if snippets.match?(/^\s*access_log\s+off\s*;/i)
          data['npm_review_reasons'] << 'HTTP logging disabled by source'
        end
        if snippets.match?(/(?:set_real_ip_from|real_ip_header|real_ip_recursive|http_cf_connecting_ip)\b/i)
          data['npm_review_reasons'] << 'Client IP trust settings'
          if data['advanced'].match?(/if\s*\(\s*\$http_cf_connecting_ip\s*=\s*(?:""|'')\s*\)\s*\{\s*return\s+(?:403|444)\s*;/i)
            data['cloudflare_only'] = true
            data['npm_review_reasons'] << 'Cloudflare peer check added'
          end
          @warnings << "#{origin} changes client IP handling. Check trusted peers and Cloudflare rules."
        end
      end
    end
    RamEvents.normalize(data)
    acl = row['access_list_id'].to_i
    if acl.positive?
      list = @lists[acl]
      if list && !list['invalid']
        data.merge!(list)
      else
        blocked = true
        @warnings << "#{origin} blocked. Review access list ##{acl}."
        data['npm_review_reasons'] << 'Missing or invalid access list'
        data.merge!('default_rule'=>'deny','allow_ids'=>[],'logic'=>'and')
      end
    end
    cert = row['certificate_id'].to_i
    if cert.positive?
      data['npm_certificate_id'] = cert
      @inventory[cert]['references'] += 1 if @inventory[cert]
      data['certificate_plan_id'] = @plans[cert] if @plans[cert]
      data['stream_tls'] = true if stream && data['tcp']
      if !stream && @domain_names.key?(cert) && !data['domains'].all? { |name| Migration.covers_name?(@domain_names[cert], name) }
        data['npm_tls_mismatch'] = true
        @warnings << "#{origin} hostname does not match the names recorded for certificate ##{cert}. Check the actual certificate."
        blocked = true
      end
      data['certificate_id'] = @certificates[cert]
      unless data['certificate_id']
        @warnings << "#{origin} blocked. Review certificate ##{cert}."
        blocked = true
      end
    end
    data['migration_blocked'] = blocked || !data['npm_review_reasons'].empty?
    kind = stream ? 'streams' : 'hosts'
    saved_id = save(kind, data)
    @service_rows << { 'kind'=>kind, 'id'=>(saved_id if @write), 'origin'=>origin, 'source_id'=>row['id'], 'name'=>data['name'],
      'active'=>data['npm_enabled'], 'login'=>data['login'], 'locations'=>Array(data['locations']).length,
      'review'=>data['npm_review_reasons'], 'certificate'=>data['npm_certificate_id'],
      'missing'=>cert.positive? && !data['certificate_id'], 'mismatch'=>data['npm_tls_mismatch'] }

  end

  def proxy_fields(row)
    {'target' => row['forward_host'] || row['forward_ip'], 'port' => row['forward_port'],
     'scheme' => row['forward_scheme'] || 'http', 'advanced' => row['advanced_config'].to_s}
  end
end

if $PROGRAM_NAME == __FILE__
  unless %w[preview import].include?(ARGV.first) && ARGV.size == 1
    abort 'Usage: bundle exec ruby lib/migration.rb preview|import'
  end
  abort 'Run setup in the management GUI before migrating.' unless File.file?(File.join(ENV.fetch('DATA', '/data'), 'gate.sqlite'))
  File.umask(0o077)
  lock = File.open(File.join(ENV.fetch('DATA', '/data'), '.offline.lock'), File::RDWR | File::CREAT | File::NOFOLLOW, 0o600)
  abort 'Stop YouShallNotPass and other offline commands first.' unless lock.flock(File::LOCK_EX | File::LOCK_NB)
  Store.setup
  abort 'No active administrator. Finish setup first.' unless Store.all('users').any? { |u| u['admin'] && u['enabled'] }
  begin
    result = ARGV.first == 'preview' ? Migration.preview : Migration.import
    puts JSON.pretty_generate(result)
  rescue ArgumentError => error
    abort error.message
  end
end
