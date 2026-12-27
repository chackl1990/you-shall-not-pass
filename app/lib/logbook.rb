# frozen_string_literal: true

require 'json'
require 'digest'
require 'securerandom'
require 'ipaddr'
require 'time'
require_relative 'store'
require_relative 'ram_events'
require_relative 'country_counters'
require_relative 'angie_diagnostic'

# Capture only the minimum fields needed by the console. Angie diagnostic
# text can include request lines, auth information and local file names.
module Logbook
  extend self
  DEFAULT_LOG_INTERVAL = 30
  GEOIP_CHECK_INTERVAL = 300
  SCOPE = /\A(?:admin|default|(?:hosts|streams):[1-9]\d{0,18})\z/
  METHODS = %w[GET HEAD POST PUT DELETE OPTIONS CONNECT TRACE PATCH COPY LOCK MKCOL MOVE PROPFIND PROPPATCH UNLOCK].freeze
  STATS = %i[requests client_errors server_errors bytes received].freeze
  # Match only Angie's diagnostic prefix, never user-controlled request text.
  DETAILS = {
    /could not build optimal proxy_headers_hash/i => 'Proxy headers do not fit the configured hash limits',
    /empty URI in redirect to named location/i => 'The error handler had no request URI',
    /connection refused/i => 'Connection refused',
    /connection reset by peer/i => 'Connection reset by peer',
    /no route to host/i => 'No route to host',
    /network is unreachable/i => 'Network unreachable',
    /no live upstreams/i => 'No healthy upstream',
    /upstream sent too big header/i => 'Response headers too large',
    /upstream prematurely closed/i => 'Upstream closed the connection early',
    /certificate verify failed/i => 'Certificate verification failed',
    /client intended to send too large/i => 'Body larger than client_max_body_size',
    /too many open files/i => 'File descriptor limit reached',
    /worker_connections exceed open file resource limit/i => 'Configured connection count exceeds open-file limit',
    /worker_connections are not enough/i => 'Worker connection limit reached',
    /no space left/i => 'Storage full',
    /address already in use/i => 'Port already in use',
    /permission denied/i => 'Permission denied',
    /no such file or directory/i => 'Missing file or socket',
    /conflicting server name/i => 'Duplicate server name',
    /(?:temporarily |is )?buffered to a temporary file/i => 'Buffer spilled to a temporary file'
  }.freeze
  PHASES = {
    /while connecting to upstream/i => 'Connecting to upstream',
    /while reading response header from upstream/i => 'Waiting for response headers',
    /while reading upstream/i => 'Reading response body',
    /while sending request to upstream/i => 'Sending request',
    /while SSL handshaking/i => 'TLS handshake',
    /while reading client request/i => 'Reading client request'
  }.freeze
  HINTS = {
    'Upstream timeout' => 'Check backend latency, reachability and proxy timeouts.',
    'Upstream unavailable' => 'Check the destination address, port and backend listener from the container.',
    'Upstream response error' => 'Check backend logs, response headers and the upstream protocol.',
    'TLS error' => 'Check the certificate chain, hostname, SNI and TLS settings.',
    'DNS resolution failed' => 'Check the configured hostname and container resolver.',
    'Access denied by rule' => 'Review the matching network and location rules.',
    'Request exceeds size limit' => 'Compare the upload size with client_max_body_size.',
    'Resource limit' => 'Check storage, open files and worker_connections.',
    'Listener unavailable' => 'Check for conflicting listener addresses and ports.',
    'Configuration error' => 'Review hostnames and custom Angie directives.',
    'Proxy header hash' => 'Check proxy_headers_hash_max_size and proxy_headers_hash_bucket_size in the HTTP configuration.',
    'Empty request URI' => 'Check the error_page handler for requests that failed before URI parsing.',
    'File or socket permission error' => 'Check directory ownership, mount permissions and socket access.',
    'File or socket missing' => 'Check mounted files and running upstream processes.',
    'Ruby-Management unavailable' => 'Check Ruby-Management startup and restart times. If this continues, check Puma and its socket.',
    'Ruby-Public unavailable' => 'Check Ruby-Public startup and restart times and its Unix socket.',
    'Upstream socket unavailable' => 'Check the upstream service and its Unix socket inside the container.',
    'Open-file configuration' => 'Check the container nofile limit against worker_connections and recreate the container after changing Compose.',
    'Connection capacity' => 'A worker ran out of connection slots. Check concurrent clients and upstream connections.',
    'Buffering' => 'Angie used a temporary buffer. This alone does not mean the request failed. Check free space on /tmp.'
  }.freeze
  ERROR_CLASSES = {
    /could not build optimal proxy_headers_hash/i => 'Proxy header hash',
    /empty URI in redirect to named location/i => 'Empty request URI',
    /could not be resolved|host not found|no resolver defined/i => 'DNS resolution failed',
    /conflicting server name/i => 'Configuration error',
    /(?:temporarily |is )?buffered to a temporary file/i => 'Buffering',
    /no such file or directory/i => 'File or socket missing',
    /upstream timed out/i => 'Upstream timeout',
    /connect\(\).* failed.*connecting to upstream|no live upstreams/i => 'Upstream unavailable',
    /upstream (?:prematurely closed|sent|response)|reading response header from upstream/i => 'Upstream response error',
    /ssl|certificate|handshake/i => 'TLS error',
    /access forbidden by rule/i => 'Access denied by rule',
    /client intended to send too large/i => 'Request exceeds size limit',
    /client sent invalid|client closed/i => 'Client request error',
    /worker_connections exceed open file resource limit/i => 'Open-file configuration',
    /worker_connections are not enough/i => 'Connection capacity',
    /too many open files|worker_connections|no space left/i => 'Resource limit',
    /bind\(\) .* failed|address already in use/i => 'Listener unavailable',
    /configuration file|directive|syntax/i => 'Configuration error',
    /permission denied/i => 'File or socket permission error'
  }.freeze

  # Only static reasons and validated scope IDs may enter the service log.
  # Throttle repeated requests across all workers, with a global memory cap.
  ACCESS_REASONS = {
    malformed_frame: 'Invalid SCGI frame',
    check_fields: 'Unexpected Angie check fields',
    invalid_scheme: 'Invalid request scheme',
    invalid_metadata: 'Invalid check metadata or forwarded address',
    wrong_channel: 'Wrong access channel',
    host_inactive: 'Host missing or disabled',
    import_pending: 'Import review incomplete',
    stale_selector: 'Angie host revision differs from active rules',
    invalid_location: 'Location blocked, missing or invalid',
    global_block: 'Global blocklist matched',
    hard_lock: 'Hard lock matched',
    cloudflare_required: 'Direct peer not verified as Cloudflare',
    deny_list: 'Deny list matched',
    default_deny: 'No matching allow rule',
    source_unavailable: 'Required list or address source unavailable',
    invalid_rule: 'Invalid access rule',
    invalid_credentials: 'Invalid Basic authentication data'
  }.freeze

  def access_denied(scope, reason)
    return unless Store.monitoring? && @denials && (label = ACCESS_REASONS[reason])
    scope = 'unknown' unless scope.is_a?(String) && scope.ascii_only? && /\A(?:global|hosts:[1-9]\d{0,18})\z/.match?(scope)
    now = Process.clock_gettime(Process::CLOCK_MONOTONIC, :second)
    key = [scope, reason]
    @denial_lock.synchronize do
      return if @denials.fetch(key, 0) > now
      if @denials.size >= 256
        @denials.shift while !@denials.empty? && @denials.first.last <= now
        return if @denials.size >= 256
      end
      @denials.delete(key)
      @denials[key] = now + 60
    end
    event('ruby_management', "Internal SCGI · Access check 403 · #{scope} · #{label}")
  rescue StandardError
    # Logging must never change a decision.
    nil
  end

  def setup
    @worker = Mutex.new
    @denial_lock = Mutex.new
    @denials = {}
    @countries&.close
    @countries = CountryCounters.new
    @geoip_checked_at = nil
    @servers = {}
    Store.db.create_table?(:nginx_errors) do
      Integer :at, null: false
      String :severity, null: false
      String :category, null: false
      Integer :occurrences, null: false
      primary_key %i[at severity category]
    end
    Store.db.create_table?(:http_hours) do
      Integer :at, null: false
      String :scope, null: false
      STATS.each { |metric| Integer metric, null: false, default: 0 }
      primary_key %i[at scope]
    end
    unless Store.db[:http_hours].columns.include?(:received)
      Store.db.alter_table(:http_hours) { add_column :received, Integer, null: false, default: 0 }
    end
    AccessArchive.setup
    RamEvents.reset
    refresh_servers(startup: true)
  end

  # Only map known server names to internal IDs. Never persist header values.
  def log_interval = @log_interval || DEFAULT_LOG_INTERVAL
  def metric_label(value) = value.to_s.gsub(/["\\\n]/) { |c| c == "\n" ? '\n' : "\\#{c}" }.freeze
  def host_names = @host_names || {}
  def host_ids = host_names.keys
  SYSTEM_SCOPES = %w[admin metrics default].to_h { |scope| [scope, %(scope="#{scope}").freeze] }.freeze
  def block_labels = @block_labels || SYSTEM_SCOPES

  def refresh_servers(startup: false)
    settings = Store.settings
    saved_scopes = []
    monitoring = settings.fetch('monitoring_enabled', true)
    LogFiles::NETWORK_LOGS.each do |scope, (key, _)|
      saved_scopes << scope if monitoring && LogFiles.persist?(settings, key)
    end
    labels = {}
    block_labels = SYSTEM_SCOPES.dup
    servers = {}
    %w[hosts streams].each do |kind|
      Store.all(kind).each do |item|
        id = Integer(item.fetch('id'))
        name = metric_label(item['name'])
        labels[id] = name if kind == 'hosts'
        type = kind == 'hosts' ? 'host' : 'stream'
        block_labels["#{kind}:#{id}"] = %(scope="#{type}",#{type}_id="#{id}",#{type}_name="#{name}").freeze
        next unless item.fetch('enabled', true)
        if monitoring && LogFiles.persist?(item)
          saved_scopes << "#{kind}:#{item['id']}"
        end
        names = kind == 'hosts' ? Array(item['domains']) : [item['auth_domain']]
        label = LogFiles.service_label(kind, item).freeze
        names.each { |name| servers[name.partition('/').first.downcase] = label unless name.to_s.empty? }
      end
    end
    @servers = servers.freeze
    @host_names = labels.freeze
    @block_labels = block_labels.freeze
    @log_interval = Integer(settings.fetch('log_interval', DEFAULT_LOG_INTERVAL)).clamp(1, 60)
    RamEvents.logging = monitoring && (settings['access_log'] != false || !saved_scopes.empty?)
    AccessArchive.configure(saved_scopes, startup: startup)
  end

  DIAGNOSTIC_HEADER = /\A(?:\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d |angie: |nginx: )\[(warn|error|crit|alert|emerg)\](?: \d+#\d+: (?:\*\d+ )?)?/
  DIAGNOSTIC_CACHE = 128
  DIAGNOSTIC_LIMIT = 8192

  def diagnostic_label(patterns, message)
    patterns.each_pair { |pattern, label| return label if pattern.match?(message) }
    nil
  end

  def classify(message)
    message = message.lstrip
    category = diagnostic_label(ERROR_CLASSES, message) || 'Other Angie diagnostic'
    detail = diagnostic_label(DETAILS, message)
    if category == 'Open-file configuration' && (limits = message.match(/(\d{1,10}) worker_connections exceed open file resource limit: (\d{1,10})/i))
      detail = "worker_connections #{limits[1]} exceeds nofile #{limits[2]}"
    end
    phase = diagnostic_label(PHASES, message)
    if phase == 'Connecting to upstream' && message.start_with?('connect() to unix:')
      if message.start_with?("connect() to unix:#{Store.data}/run/management.sock failed ",
                             "connect() to unix:#{Store.data}/run/checks.sock failed ",
                             "connect() to unix:#{Store.data}/run/app.sock failed ")
        category = 'Ruby-Management unavailable'
      elsif message.start_with?("connect() to unix:#{Store.data}/run/public.sock failed ")
        category = 'Ruby-Public unavailable'
      else
        category = 'Upstream socket unavailable'
      end
    end
    [category, detail, phase]
  end

  # Only explicit ssl_reject_handshake events. Never forward raw messages.
  TLS_REJECTED = /\A\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d \[info\] (\d+)#\d+: \*(\d+) handshake rejected while SSL handshaking(?=,|$)/
  # Only accept the filtered JSON record from the HTTP ClientHello callback.
  # Bind by worker and connection, never by client IP or listener address.
  TLS_NAME = /\A\{"time":"[^"]+","level":"debug","pid":(\d+),"tid":\d+,"connection":(\d+),"src":"ngx_http_request[.]c","message":"SSL server name: \\"([a-zA-Z0-9.-]{1,254})\\""}\n?\z/
  attr_reader :countries

  def consume(io)
    # Cache only fingerprints and fixed labels, never raw messages, paths or
    # request fields. Resolve the service on each line across config reloads.
    cache = {}
    # A worker checks SNI and rejects synchronously. Retain at most one
    # candidate per worker, bounded across reloads and discarded on EOF.
    names = {}
    io.binmode
    continuation = false
    while (line = io.gets(DIAGNOSTIC_LIMIT))
      skip = continuation
      continuation = line.bytesize == DIAGNOSTIC_LIMIT && !line.end_with?("\n")
      next if skip
      header = DIAGNOSTIC_HEADER.match(line)
      unless header
        if line.start_with?('{')
          if (hello = TLS_NAME.match(line))
            name = hello[3].downcase.delete_suffix('.')
            if AccessArchive::REQUEST_HOST.match?(name)
              names[hello[1]] = [hello[2], name]
              names.shift if names.size > 64
            end
          end
        elsif (rejected = TLS_REJECTED.match(line))
          connection, name = names.delete(rejected[1])
          name = '/' unless connection == rejected[2]
          client = AngieDiagnostic.context(line.chomp, rejected.end(0))['client']
          peer = client.to_s[/\A\[?([0-9a-fA-F:.]{2,45})\]?\z/, 1]
          @countries.record(:tls_rejected, peer)
          if peer && Store.monitoring? && AccessArchive.saving?('tls_rejected')
            AccessArchive.append('scope'=>'tls_rejected', 'ip'=>peer, 'at'=>Time.now.to_i, 'sni'=>name)
          end
        end
        next
      end
      line.chomp!
      start = header.end(0)
      stop = line.index(AngieDiagnostic::BOUNDARY, start) || line.bytesize
      message = line.byteslice(start, stop - start)
      fingerprint = Digest::SHA256.digest(message)
      labels = cache[fingerprint]
      unless labels
        cache.shift if cache.size >= DIAGNOSTIC_CACHE
        cache[fingerprint] = labels = classify(message)
      end
      category, detail, phase = labels
      context = AngieDiagnostic.context(line, stop)
      service = @servers[context['server']&.downcase]
      scope = service ? LogFiles.service_scope(service) : 'default'
      policy = AccessArchive.saving?(scope) ? AccessArchive.url_policy(scope) : nil
      diagnostic = AngieDiagnostic.render(header[0], message, context, policy)
      diagnostic << ' [truncated]' if continuation
      hint = HINTS[category]
      fields = [header[1], service, category, detail, phase, hint, diagnostic].map { |field| field || '-' }
      LogFiles.write('errors', fields.join('  '))
    end
  ensure
    io.close unless io.closed?
  end

  def errors(user)
    return [] unless user['admin'] == true
    AccessArchive.current('errors', user).reverse_each.filter_map do |_, line|
      stamp, severity, scope, category, detail, phase, hint, diagnostic = line.chomp.split('  ', 8)
      next unless hint
      {'at'=>Time.iso8601(stamp).to_i, 'severity'=>severity, 'scope'=>scope == '-' ? nil : LogFiles.service_scope(scope),
       'category'=>category, 'detail'=>detail, 'phase'=>phase, 'hint'=>hint, 'diagnostic'=>diagnostic, 'occurrences'=>1}
    end
  end

  def event(source, message)
    LogFiles.write(source, message) if Store.data && Store.monitoring?
  end

  def management(message)
    event('ruby_management', message)
    warn message
  end

  def text(kind, user, scope: '', ip: '', search: '')
    if %w[access saved_access].include?(kind)
      return AccessArchive.recent(user, Access.scope_labels(user).keys, scope: scope, ip: ip,
                                  raw: true, search: search).reverse!
    end
    raise ArgumentError unless LogFiles::SOURCES.key?(kind)
    AccessArchive.current(kind, user, scope: scope, search: search)
  end

  def directory = RamEvents.root || File.join(Store.data, 'nginx')
  def active = File.join(directory, 'access.log')

  def recent_http
    return enum_for(__method__) unless block_given?
    RamEvents.recent.each { |row| yield row }
  end

  def bucket(at, scope)
    { at: at, scope: scope, requests: 0, bytes: 0, received: 0, client_errors: 0, server_errors: 0 }
  end

  # A final flush at shutdown may overlap the regular maintenance worker.
  def tick(_pid = nil, now: Time.now.to_i)
    @worker.synchronize { maintain(now) }
  end

  def maintain(now)
    unless @geoip_checked_at && (now - @geoip_checked_at).between?(0, GEOIP_CHECK_INTERVAL - 1)
      @countries.check_database
      @geoip_checked_at = now
    end
    RamEvents.flush
  end

  def retention_cutoff(now)
    now - 86_400 * Integer(Store.settings.fetch('retention', 30)).clamp(1, 365)
  end

  # Finish historical deletes before the scheduler opens a backup snapshot.
  def retention(now:)
    cutoff = retention_cutoff(now)
    records = Store.db[:records]
    records.where(kind: 'audit').where { updated < cutoff }.delete
    event_time = Sequel.function(:json_extract, :payload, '$.at')
    records.where(kind: 'login_logs').where((Sequel[:updated] < cutoff) | (event_time < cutoff)).delete
    Store.db[:nginx_errors].where { at < cutoff }.delete
    Store.db[:http_hours].where { at < cutoff }.delete
  end

  # Only HTTP traffic for currently assigned services is included. This excludes
  # the management interface, health probes and unmatched default requests.
  def history(user, days: 1, now: Time.now.to_i, hosts: nil)
    size, count = days == 7 ? [86_400, 7] : [3600, 24]
    first = (now / size - count + 1) * size
    groups = count.times.map { |i| bucket(first + size * i, nil) }
    labels = Access.scope_labels(user)
    allowed = labels.keys.grep(/\A(?:hosts|streams):/)
    if hosts
      allowed.each do |scope|
        next unless scope.start_with?('hosts:')
        name = labels[scope].delete_suffix(" · #{scope}")
        hosts[scope] = {name: name, series: Array.new(count)}
      end
    end
    dataset = Store.db[:http_hours].where(scope: allowed, at: first..now)
    dataset.each do |row|
      index = (row[:at] - first) / size
      totals = groups[index]
      STATS.each { |key| totals[key] += row[key] }
      next unless (host = hosts&.[](row[:scope]))
      interval = host[:series][index] ||= bucket(totals[:at], row[:scope])
      STATS.each { |key| interval[key] += row[key] }
    end
    groups
  end

  def bytes(value)
    unit = 0
    while value >= 1024 && unit < 5
      value /= 1024.0
      unit += 1
    end
    "#{unit.zero? ? value : value.round(1)} #{%w[B KiB MiB GiB TiB PiB][unit]}"
  end
end
