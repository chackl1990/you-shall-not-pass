# frozen_string_literal: true

require 'ipaddr'
require 'time'
require_relative 'store'
require_relative 'feeds'
require_relative 'logbook'

# All decisions work on local data. DNS, HTTP and GeoIP downloads happen in Feeds.tick.
module Access
  extend self
  class Unavailable < StandardError; end

  def setup
    @compiled_lists = {}
    @static_rules = {}
    Feeds.setup
    Logbook.setup
    # Keep locks for other hosts out of the hot path, even when automatic
    # lockouts have accumulated. Only lock records occupy this index.
    Store.db.run(<<~SQL)
      CREATE INDEX IF NOT EXISTS locks_by_scope
      ON records(kind, json_extract(payload, '$.scope')) WHERE kind = 'locks'
    SQL
    @locks = Store.db[:records].select(:payload).where(kind:'locks')
                  .where(Sequel.function(:json_extract, :payload, '$.scope') => ['global', :$scope])
                  .prepare(:select, :locks_by_scope)
    Store.db.create_table?(:failed_attempts) do
      String :scope, null: false
      String :ip, null: false
      Integer :attempts, null: false
      primary_key %i[scope ip]
    end
  end

  def address(value)
    raise ArgumentError, 'Expected one IP address' unless value.is_a?(String) && value.match?(/\A[\da-fA-F.:]+\z/)

    ip = IPAddr.new(value)
    ip.ipv4_mapped? ? ip.native : ip
  end

  # Authentication and relay quotas only: never change the address used for
  # ACLs, logging, grants, or persistent manually managed locks.
  def rate_address(value)
    ip = address(value)
    ip.ipv6? ? ip.mask(64).to_s + '/64' : ip.to_s
  end

  def range(value)
    if value.include?('-')
      first, last = value.split('-', 2)
      left, right = address(first), address(last)
      raise ArgumentError, 'Invalid IP range' unless left.family == right.family && left.to_i <= right.to_i
      left..right
    elsif value.include?('/')
      raise ArgumentError, 'Expected CIDR' unless value.match?(/\A[\da-fA-F.:]+\/\d{1,3}\z/)
      raise ArgumentError, 'Use IPv4 CIDR instead' if value.include?(':') && IPAddr.new(value.split('/').first).ipv4_mapped?
      IPAddr.new(value).to_range
    else
      ip = address(value)
      ip..ip
    end
  end

  # Binary search over disjoint intervals, shared by feed and local list matching.
  class Ranges
    def initialize(values)
      # Drop the IPAddr/Range objects immediately. Keep two dense integer
      # arrays per family instead of one heap object per retained interval.
      @by_family = {}
      values.each do |value|
        r = Access.range(value)
        (@by_family[r.begin.family] ||= []) << [r.begin.to_i, r.end.to_i]
      end
      @by_family.transform_values! do |ranges|
        starts = []
        ends = []
        ranges.sort_by!(&:first)
        ranges.each do |first, last|
          if !ends.empty? && first <= ends.last + 1
            ends[-1] = last if last > ends.last
          else
            starts << first
            ends << last
          end
        end
        [starts, ends]
      end
    end

    def include?(ip)
      starts, ends = @by_family[ip.family]
      return false unless ends
      value = ip.to_i
      index = ends.bsearch_index { |last| last >= value }
      !index.nil? && value >= starts[index]
    end
  end

  def dns?(entry)
    entry.bytesize <= 253 && entry.match?(/[A-Za-z]/) && entry.include?('.') &&
      entry.split('.', -1).all? { |s| s.match?(/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/i) }
  end

  def validate!(list)
    raise ArgumentError, 'List name required' if list['name'].to_s.strip.empty?
    entries = Array(list['entries'])
    raise ArgumentError, 'Invalid list entries' unless entries.all? { |e| e.is_a?(String) && !e.empty? }
    case list['type']
    when 'ip' then entries.each { |e| address(e) }
    when 'mixed' then entries.each { |entry| range(entry) unless dns?(entry) }
    when 'network' then entries.each { |e| range(e) }
    when 'country'
      raise ArgumentError, 'Expected two-letter country code' unless entries.all? { |e| e.match?(/\A[a-z]{2}\z/i) }
    when 'dns'
      raise ArgumentError, 'Expected DNS name' unless entries.all? { |e| dns?(e) }
    when 'feed' then Feeds.validate!(list)
    when 'combined'
      by_id = Store.all('lists').to_h { |item| [item['id'], item] }
      by_id[list['id']] = list
      validate_tree!(list, by_id, [], {})
    else raise ArgumentError, 'Unknown list type'
    end
    list
  end

  def validate_tree!(list, by_id, path, visited)
    id = list['id']
    raise ArgumentError, 'Combined list cycle or excessive nesting' if path.include?(id) || path.size > 32
    return if visited[id]
    Array(list['list_ids']).each do |child_id|
      child = by_id[child_id]
      raise ArgumentError, 'Unknown nested list' unless child
      validate_tree!(child, by_id, path + [id], visited) if child['type'] == 'combined'
    end
    visited[id] = true
  end

  def validate_lock!(record)
    raise ArgumentError, 'Unknown lock' unless %w[white soft hard].include?(record['type'])
    raise ArgumentError, 'Invalid scope' unless record['scope'].to_s.match?(/\A(?:admin|global|(?:hosts|streams):[1-9]\d*)\z/)
    value = record.fetch('rule', '').to_s
    range(value) unless dns?(value)
    record
  end

  DEFAULT_STREAM_CHECK_INTERVAL = 3

  def stream_check_interval(settings)
    raw = settings.fetch('stream_check_interval', DEFAULT_STREAM_CHECK_INTERVAL).to_s.strip.tr(',', '.')
    if raw.match?(/\A[0-9]{1,2}(?:\.[0-9]+)?\z/)
      seconds = Float(raw)
      return seconds if seconds.between?(0.1, 60)
    end
    raise ArgumentError, 'TCP/UDP permission check interval must be 0.1–60 seconds'
  end

  def metrics_list?(list)
    list.is_a?(Hash) && %w[ip network].include?(list['type'])
  end

  # Resolve the selected static lists once per revision, never per address.
  # An empty selection is unrestricted. A selected empty list grants nothing.
  def metrics_ranges(ids)
    raise ArgumentError, 'Invalid metrics IP list selection' unless ids.is_a?(Array)
    entries = ids.flat_map do |id|
      list = id.is_a?(Integer) && id.positive? && Store.get('lists', id)
      raise ArgumentError, 'Choose an existing static IP or network list.' unless metrics_list?(list)
      next [] if list['enabled'] == false
      raise ArgumentError, 'Invalid metrics IP list' unless list.fetch('enabled', true) == true && list['entries'].is_a?(Array)
      validate!(list)
      list['entries']
    end
    Ranges.new(entries)
  end

  def metrics_allowed?(ids, ip)
    return true if ids == []
    revision = Store.list_revision
    cached = @metrics_ranges
    unless cached && cached[0].equal?(revision) && cached[1] == ids
      cached = [revision, ids, metrics_ranges(ids)]
      @metrics_ranges = cached
    end
    cached[2].include?(ip)
  rescue ArgumentError, TypeError, RangeError, Sequel::Error, JSON::ParserError
    false
  end

  def validate_settings!(settings)
    Array(settings['trusted_proxies']).each { |value| range(value) unless dns?(value) }
    source = Feeds.country_source(settings)
    raise ArgumentError, 'Choose a country source' unless %w[ipdeny mmdb paused].include?(source)
    Feeds.url(Feeds.country_url(settings['geoip_url'].to_s)) if source == 'mmdb'
    {'session_hours'=>1..24,'remember_days'=>1..90,'api_token_days'=>1..30}.each do |key, range|
      raise ArgumentError, "Invalid #{key}" if settings.key?(key) && !(settings[key].is_a?(Integer) && range.cover?(settings[key]))
    end
    settings['stream_check_interval'] = stream_check_interval(settings)
    raise ArgumentError, 'Log interval must be 1–60 seconds' unless Integer(settings.fetch('log_interval', Logbook::DEFAULT_LOG_INTERVAL)).between?(1, 60)
    raise ArgumentError, 'DNS grace outside 0–86400s' unless Integer(settings.fetch('dns_grace', 300)).between?(0, 86_400)
    raise ArgumentError, 'Retention outside 1–365 days' unless Integer(settings.fetch('retention', 30)).between?(1, 365)
    settings
  end

  # Cache only parsed address bounds, keyed by the exact rule text. Lock
  # type, expiry, scope, assignments and DNS answers are checked afresh.
  RULE_LOCK = Mutex.new
  def matches?(rule, ip)
    bounds = RULE_LOCK.synchronize { @static_rules[rule] }
    unless bounds
      return Feeds.dns(rule).include?(ip.to_s) if dns?(rule)
      r = range(rule)
      bounds = [r.begin.family, r.begin.to_i, r.end.to_i].freeze
      RULE_LOCK.synchronize do
        @static_rules.shift if @static_rules.size >= 1024
        @static_rules[rule] = bounds
      end
    end
    ip.family == bounds[0] && ip.to_i.between?(bounds[1], bounds[2])
  end

  # Walk from the TCP peer inward. Untrusted peers cannot choose the visitor address.
  def client_ip(peer, xff = nil, real = nil, cloudflare: false, settings: nil)
    current = address(peer)
    chain = xff.to_s.strip.empty? ? real.to_s : xff.to_s
    return current.to_s if chain.empty?
    if cloudflare
      # CF-Connecting-IP is a single address, never a forwarded chain.
      return current.to_s unless Feeds.cloudflare?(current)
      visitor = address(chain).to_s
      yield visitor if block_given?
      return visitor
    end
    trusted = Array((settings || Store.settings)['trusted_proxies'])
    return current.to_s if trusted.empty?
    chain.split(',', -1).reverse_each do |hop|
      break unless trusted.any? { |rule| matches?(rule, current) }
      current = address(hop.strip)
    end
    current.to_s
  end

  # A global hard lock also applies when the last blocklist is removed.
  # The prepared lock query is indexed by scope and ignores host locks.
  def global_filter?(settings)
    return true if Array(settings['global_ids']).any?
    @locks.call(scope: 'global').any? do |record|
      lock = JSON.parse(record[:payload])
      expiry = lock['expires_at'].to_i
      lock['type'] == 'hard' && (expiry <= 0 || expiry > Time.now.to_i)
    end
  end

  # Redirects also check host policy. The default site and inactive HTTP-01 routes only
  # use these global checks. A verified
  # Cloudflare visitor must pass the global rules in addition to the edge.
  # Use the same settings snapshot for both and never trust a stale feed.
  def check_global(peer, xff, real, cf, &)
    settings = Store.settings
    if cf && global_filter?(settings) && Feeds.index('cloudflare').include?(address(peer))
      return :deny unless check(nil, peer, scope: 'admin', settings: settings, &) == :allow
      ip = cf
    else
      ip = client_ip(peer, xff, real, settings: settings)
    end
    check(nil, ip, scope: 'admin', peer: peer, settings: settings, &)
  rescue Unavailable
    refused(:source_unavailable, &)
  rescue ArgumentError
    refused(:invalid_rule, &)
  end

  def lock(scope, ip)
    lock_for(scope, address(ip))
  end

  def lock_for(scope, visitor)
    rows = @locks.call(scope:scope.to_s.encode(Encoding::UTF_8))
    return if rows.empty?
    now = Time.now.to_i
    result = nil
    rows.each do |record|
      row = JSON.parse(record[:payload])
      expires = row['expires_at'].to_i
      next if expires.positive? && expires <= now
      next unless matches?(row['rule'], visitor)
      case row['type']
      when 'white' then result = :white
      when 'hard' then result = :hard unless result == :white
      when 'soft' then result ||= :soft
      end
    end
    result
  end
  private :lock_for

  # SQLite's immediate transaction serializes successful resets and failed attempts.
  def attempt(scope, ip, success, setup: false)
    ip = address(ip).to_s
    Store.db.transaction(mode: :immediate) do
      state = lock(scope, ip)
      accepted = !!success && !%i[soft hard].include?(state)
      key = { scope: scope, ip: ip }
      counter = Store.db[:failed_attempts].where(key)
      if accepted
        counter.delete
      elsif state.nil?
        count = counter.get(:attempts).to_i + 1
        counter.delete
        if count >= 5
          Store.save('locks', 'scope' => scope, 'type' => 'soft', 'rule' => ip,
                              'automatic' => true, 'at' => Time.now.to_i)
        else
          Store.db[:failed_attempts].insert(key.merge(attempts: count))
        end
      end
      Store.save('login_logs', 'scope' => scope, 'ip' => ip, 'success' => accepted,
                               'setup' => setup, 'at' => Time.now.to_i) unless state == :hard
      accepted
    end
  end

  # Always read the current DB row, including uncommitted changes. Reuse
  # only static parsing, never a decision, a DNS result or a session.
  LIST_LOCK = Mutex.new
  def compiled_list(list)
    entries = Array(list['entries'])
    id, type = list.values_at('id', 'type')
    cacheable = id.is_a?(Integer) && entries.size <= 1024
    raise ArgumentError if list['name'].to_s.strip.empty?
    if cacheable
      hit = LIST_LOCK.synchronize { @compiled_lists[id] }
      return hit[2] if hit && hit[0] == type && hit[1].eql?(entries)
    end
    # Ranges validates networks while building the index. IP-only lists
    # additionally reject CIDRs and ranges, including for OTP exemptions.
    raise ArgumentError unless entries.all? { |e| e.is_a?(String) && !e.empty? }
    raise ArgumentError if type == 'ip' && entries.any? { |e| e.match?(/[\/-]/) }
    names, static = type == 'mixed' ? entries.partition { |e| dns?(e) } : [[], entries]
    compiled = [Ranges.new(static), names].freeze
    if cacheable
      snapshot = entries.map { |s| s.dup.freeze }.freeze
      LIST_LOCK.synchronize do
        @compiled_lists.shift if @compiled_lists.size >= 64 && !@compiled_lists.key?(id)
        @compiled_lists[id] = [type.dup.freeze, snapshot, compiled]
      end
    end
    compiled
  end

  class Matcher
    def initialize(ip)
      @ip = ip
      @results = {}
    end

    def any?(ids, path = [])
      Array(ids).any? do |id|
        raise Unavailable if path.include?(id) || path.length > 32
        @results.fetch(id) do
          list = Store.get('lists', id) || raise(Unavailable)
          @results[id] = list['enabled'] != false && match?(list, path + [id])
        end
      end
    end

    def match?(list, path)
      entries = Array(list['entries'])
      case list['type']
      when 'ip', 'network', 'mixed'
        ranges, names = Access.compiled_list(list)
        ranges.include?(@ip) || names.any? { |name| Feeds.dns(name).include?(@ip.to_s) }
      when 'dns' then entries.any? { |name| Feeds.dns(name).include?(@ip.to_s) }
      when 'country' then entries.map(&:upcase).include?(Feeds.country(@ip))
      when 'feed' then Feeds.ranges(list).include?(@ip)
      when 'combined' then any?(list['list_ids'], path)
      else raise Unavailable
      end
    end
  end

  # Evaluate every assigned list before granting an OTP exemption. A stale
  # reference or a changed list type must never relax authentication.
  def skip_otp?(resource, ip)
    return false unless resource.is_a?(Hash)
    ids = resource['otp_bypass_ids']
    return false unless ids.is_a?(Array) && ids.any?

    visitor = address(ip)
    matched = false
    ids.each do |id|
      return false unless id.is_a?(Integer) && id.positive?
      list = Store.get('lists', id)
      return false unless list.is_a?(Hash) && %w[ip network].include?(list['type'])
      next if list['enabled'] == false
      return false unless list.fetch('enabled', true) == true && list['entries'].is_a?(Array)
      ranges, = compiled_list(list)
      matched ||= ranges.include?(visitor)
    end
    matched
  rescue ArgumentError, TypeError, RangeError, Sequel::Error, JSON::ParserError
    false
  end

  # :allow = no login needed, :login = validate session or credentials, :deny = refuse.
  def check(host, ip, scope:, peer: ip, metrics: false, settings: Store.settings, &)
    return refused(:import_pending, &) if host && host['migration_blocked']
    visitor = address(ip)
    matcher = Matcher.new(visitor)
    return refused(:global_block, &) if matcher.any?(settings['global_ids'])
    return refused(:metrics_network, &) if metrics && !metrics_allowed?(settings.fetch('metrics_allow_ids', []), visitor)
    return refused(:cloudflare_required, &) if host && host['cloudflare_only'] && !Feeds.cloudflare?(address(peer))
    state = lock_for(scope, visitor)
    return refused(:hard_lock, &) if state == :hard
    return :allow unless host

    positive, negative = matcher.any?(host['allow_ids']), matcher.any?(host['deny_ids'])
    permitted = if positive && negative
                  host['conflict'] == 'allow'
                elsif positive || negative
                  positive
                else
                  host.fetch('default_rule', 'allow') == 'allow'
                end
    unless permitted
      return :login if host.fetch('login', 'none') != 'none' && host['logic'] == 'or'
      return refused(negative ? :deny_list : :default_deny, &)
    end
    return :allow if host.fetch('login', 'none') == 'none' || host['logic'] == 'or'

    return :allow if matcher.any?(host['bypass_ids'])
    return :allow if host['login'] == 'totp' && state != :soft && skip_otp?(host, ip)

    :login
  rescue Unavailable
    refused(:source_unavailable, &)
  rescue ArgumentError
    refused(:invalid_rule, &)
  end

  # Only the internal NGINX listener needs a reason. Keep the public decision
  # unchanged and never re-run a rule or fetch a second policy snapshot.
  def refused(reason)
    yield reason if block_given?
    :deny
  end
  private :refused

  def scope_labels(user)
    labels = user['admin'] ? { 'admin' => 'Administration', 'global' => 'Global' } : {}
    %w[hosts streams].each do |kind|
      Store.all(kind).each do |resource|
        next unless user['admin'] || Array(resource['manager_ids']).include?(user['id'])
        key = "#{kind}:#{resource['id']}"
        name = resource['name'].to_s
        labels[key] = name.empty? ? key : "#{name} · #{key}"
      end
    end
    labels
  end

  # The NPM log API filters this projection by authorized scope.
  def http_log = Logbook.recent_http

  def recent_log(kind, user, scope: '', ip: '', result: '', limit: 500)
    return Logbook.errors(user) if kind == 'errors'
    raise ArgumentError, 'Unknown log' unless %w[access saved_access login_logs audit].include?(kind)
    labels = scope_labels(user) unless user['admin'] && %w[login_logs audit].include?(kind)
    if kind == 'saved_access'
      return AccessArchive.recent(user, labels.keys, scope: scope, ip: ip)
    end
    if kind == 'access'
      return http_log.lazy.select { |row| user['admin'] || labels.key?(row['scope']) }
                 .select { |row| scope.empty? || scope == row['scope'] }
                 .select { |row| row['ip'].to_s.include?(ip) }.take(500).to_a
    end
    query = Store.db[:records].where(kind: kind)
    scope_key = Sequel.function(:json_extract, :payload, '$.scope')
    query = query.where(scope_key => labels.keys) unless user['admin']
    query = query.where(scope_key => scope) unless scope.empty?
    if kind == 'login_logs'
      query = query.where(Sequel.function(:instr, Sequel.function(:json_extract, :payload, '$.ip'), ip) > 0) unless ip.empty?
      if %w[success failed].include?(result)
        query = query.where(Sequel.function(:json_extract, :payload, '$.success') => (result == 'success' ? 1 : 0))
      end
    end
    query.reverse_order(:id).limit(limit).select_map(:payload).map do |s|
      row = JSON.parse(s)
      if kind == 'login_logs'
        row.slice('at', 'ip', 'scope', 'success', 'setup')
      else
        # A manager can audit their service without learning other operators' names.
        actor = if user['admin']
                  row['actor']
                elsif row['actor'] == user['username']
                  'You'
                else
                  'Another operator'
                end
        action = row['action']
        action = 'Configuration change' unless user['admin'] || %w[Created Updated Deleted].include?(action)
        event = row.slice('at', 'scope').merge('actor' => actor, 'action' => action)
        if user['admin'] && row['npm_audit_id']
          event['source_id'] = action.to_s[/ #(\d+)\z/, 1]
          event['source_user'] = actor.to_s[/\ANPM user #(\d+)\z/, 1]
          event['action'] = action.to_s.sub(/ #\d+\z/, '')
          event['actor'] = 'NPM user'
        end
        event
      end
    end
  end
end
