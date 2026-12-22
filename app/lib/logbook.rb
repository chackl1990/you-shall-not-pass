# frozen_string_literal: true

require 'json'
require 'digest'
require 'securerandom'
require 'ipaddr'
require 'time'
require_relative 'store'
require_relative 'ram_events'
require_relative 'country_counters'

# Capture only the minimum fields needed by the console. Nginx diagnostic
# text can include request lines, auth information and local file names.
module Logbook
  extend self
  SCOPE = /\A(?:admin|default|(?:hosts|streams):[1-9]\d{0,18})\z/
  METHODS = %w[GET HEAD POST PUT DELETE OPTIONS CONNECT TRACE PATCH COPY LOCK MKCOL MOVE PROPFIND PROPPATCH UNLOCK].freeze
  STATS = %i[requests client_errors server_errors bytes].freeze
  # Match only Nginx's diagnostic prefix, never user-controlled request text.
  DETAILS = {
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
    'Configuration error' => 'Review hostnames and custom Nginx directives.',
    'File or socket permission error' => 'Check directory ownership, mount permissions and socket access.',
    'File or socket missing' => 'Check mounted files and running upstream processes.',
    'Ruby-Management unavailable' => 'Check Ruby-Management startup and restart times. If this continues, check Puma and its socket.',
    'Upstream socket unavailable' => 'Check the upstream service and its Unix socket inside the container.',
    'Open-file configuration' => 'Check the container nofile limit against worker_connections and recreate the container after changing Compose.',
    'Connection capacity' => 'A worker ran out of connection slots. Check concurrent clients and upstream connections.',
    'Buffering' => 'Nginx used a temporary buffer. This alone does not mean the request failed. Check free space on /tmp.'
  }.freeze
  ERROR_CLASSES = {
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

  def setup
    @worker = Mutex.new
    @guard = Mutex.new
    @pending = Hash.new(0)
    @countries&.close
    @countries = CountryCounters.new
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
      STATS.each { |metric| Integer metric, null: false }
      primary_key %i[at scope]
    end
    AccessArchive.setup
    RamEvents.reset
    refresh_servers(startup: true)
  end

  # Only map known server names to internal IDs. Never persist header values.
  def log_interval = @log_interval || 15
  def metric_label(value) = value.to_s.gsub(/["\\\n]/) { |c| c == "\n" ? '\n' : "\\#{c}" }.freeze
  def host_names = @host_names || {}
  def host_ids = host_names.keys

  def refresh_servers(startup: false)
    settings = Store.settings
    saved_scopes = []
    monitoring = settings.fetch('monitoring_enabled', true)
    labels = {}
    servers = {}
    %w[hosts streams].each do |kind|
      Store.all(kind).each do |item|
        if kind == 'hosts'
          labels[Integer(item.fetch('id'))] = metric_label(item['name'])
        end
        next unless item.fetch('enabled', true)
        if monitoring && item['persist_access_log'] == true
          saved_scopes << "#{kind}:#{item['id']}"
        end
        names = kind == 'hosts' ? Array(item['domains']) : [item['auth_domain']]
        names.each { |name| servers[name.partition('/').first.downcase] = "#{kind}:#{item['id']}" unless name.to_s.empty? }
      end
    end
    @servers = servers.freeze
    @host_names = labels.freeze
    @log_interval = Integer(settings.fetch('log_interval', 15)).clamp(1, 60)
    RamEvents.logging = monitoring && (settings['access_log'] != false || !saved_scopes.empty?)
    AccessArchive.configure(saved_scopes, startup: startup)
  end

  # Keep the existing SQLite grouping key compatible with historical data.
  DIAGNOSTIC_HEADER = /\A(?:\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d |nginx: )\[(warn|error|crit|alert|emerg)\](?: \d+#\d+: (?:\*\d+ )?)?/
  DIAGNOSTIC_FIELDS = /, (?:client|request|host|upstream|server): /
  DIAGNOSTIC_CACHE = 128

  def diagnostic_label(patterns, message)
    patterns.each_pair { |pattern, label| return label if pattern.match?(message) }
    nil
  end

  def classify(message)
    message = message.lstrip
    category = diagnostic_label(ERROR_CLASSES, message) || 'Other Nginx diagnostic'
    detail = diagnostic_label(DETAILS, message)
    if category == 'Open-file configuration' && (limits = message.match(/(\d{1,10}) worker_connections exceed open file resource limit: (\d{1,10})/i))
      detail = "worker_connections #{limits[1]} exceeds nofile #{limits[2]}"
    end
    phase = diagnostic_label(PHASES, message)
    if phase == 'Connecting to upstream' && message.start_with?('connect() to unix:')
      if message.start_with?("connect() to unix:#{Store.data}/run/app.sock failed ")
        category = 'Ruby-Management unavailable'
      else
        category = 'Upstream socket unavailable'
      end
    end
    [category, detail, phase]
  end

  # Only NGINX's explicit ssl_reject_handshake event. Discard client details
  # and unrelated info messages before the diagnostic cache or persistence.
  TLS_REJECTED = /\A\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d \[info\] \d+#\d+: \*\d+ handshake rejected while SSL handshaking(?:,|$)/
  attr_reader :countries

  def consume(io)
    # Cache only fingerprints and fixed labels, never raw messages, paths or
    # request fields. Resolve the service on each line across config reloads.
    cache = {}
    io.binmode
    while (line = io.gets(8192))
      header = DIAGNOSTIC_HEADER.match(line)
      unless header
        if TLS_REJECTED.match?(line)
          peer = line[/, client: \[?([0-9a-fA-F:.]{2,45})\]?(?:,|$)/, 1]
          @countries.record(:tls_rejected, peer)
        end
        next
      end
      start = header.end(0)
      stop = line.index(DIAGNOSTIC_FIELDS, start) || line.bytesize
      message = line.byteslice(start, stop - start)
      fingerprint = Digest::SHA256.digest(message)
      labels = cache[fingerprint]
      unless labels
        cache.shift if cache.size >= DIAGNOSTIC_CACHE
        cache[fingerprint] = labels = classify(message)
      end
      category, detail, phase = labels
      server = line[/, server: ([a-z0-9_.*-]{1,253})(?:,|\s|$)/i, 1]
      scope = server && @servers[server.downcase]
      group = [category, scope, detail, phase].join('|')
      key = [Time.now.to_i / 60 * 60, header[1], group]
      @guard.synchronize { @pending[key] += 1 }
    end
  ensure
    io.close unless io.closed?
  end

  def flush_errors
    pending = @guard.synchronize { @pending.dup }
    return if pending.empty?
    Store.db.transaction(mode: :immediate) do
      pending.each do |(at, severity, category), n|
        Store.db[:nginx_errors].insert_conflict(
          target: %i[at severity category], update: { occurrences: Sequel[:occurrences] + n }
        ).insert(at: at, severity: severity, category: category, occurrences: n)
      end
    end
    @guard.synchronize do
      pending.each { |key, n| @pending[key] -= n }
      @pending.delete_if { |_, n| n.zero? }
    end
  end

  def errors(user)
    return [] unless user['admin'] == true
    Store.db[:nginx_errors].reverse_order(:at).limit(500).all.map do |r|
      category, scope, detail, phase = r[:category].split('|')
      # Older summaries retained the phase and errno, but not the target.
      if phase == 'Connecting to upstream' && category == 'Other Nginx diagnostic' && detail == 'Connection refused'
        category = 'Upstream unavailable'
      end
      hint = HINTS[category]
      if phase == 'Connecting to upstream' && category == 'File or socket missing'
        hint = 'Upstream path missing. Compare Ruby restart times and check upstream sockets. Target unknown.'
      end
      r.transform_keys(&:to_s).merge('category'=>category, 'scope'=>scope, 'detail'=>detail,
                                    'phase'=>phase, 'hint'=>hint)
    end
  end

  # Only explicit diagnostics may enter the UI. stdout contains the setup
  # token, and the renderer's output pipe carries private HTML frames.
  PROCESS_LOGS = {'ruby_management'=>[], 'ruby_public'=>[]}.freeze
  PROCESS_LOCK = Mutex.new

  def event(source, message)
    return unless Store.monitoring?
    PROCESS_LOCK.synchronize do
      rows = PROCESS_LOGS.fetch(source)
      rows.shift if rows.size >= 500
      rows << [Time.now.to_i, message[0, 512].gsub(/[[:cntrl:]]/, ' ')]
    end
  end

  def management(message)
    event('ruby_management', message)
    warn message
  end

  def text(kind, user, scope: '', ip: '')
    if PROCESS_LOGS.key?(kind)
      raise Management::Forbidden unless user['admin'] == true
      return PROCESS_LOCK.synchronize { PROCESS_LOGS.fetch(kind).dup }
    end
    raise Management::Forbidden if kind == 'errors' && user['admin'] != true
    raise ArgumentError unless %w[errors access saved_access audit].include?(kind)
    labels = Access.scope_labels(user)
    # Both the current URL and older saved-access bookmarks read only files.
    kind = 'saved_access' if kind == 'access'
    Access.recent_log(kind, user, scope: scope, ip: ip).reverse.map do |row|
      service = labels[row['scope']] || row['scope']
      fields = case kind
               when 'access', 'saved_access'
                 [service, row['ip'], row['method'], row['status'], Logbook.bytes(row['bytes'])]
               when 'audit'
                 [service, ("Source ID #{row['source_id']}" if row['source_id']),
                  ("User ID #{row['source_user']}" if row['source_user']), row['actor'], row['action']]
               else
                 [row['severity'], service, row['category'], row['phase'], row['detail'], row['hint'], "×#{row['occurrences']}"]
               end
      [row['at'], fields.compact.join('  ').gsub(/[[:cntrl:]]/, ' ')]
    end
  end

  def directory = RamEvents.root || File.join(Store.data, 'nginx')
  def active = File.join(directory, 'access.log')

  def recent_http
    return enum_for(__method__) unless block_given?
    RamEvents.recent.each { |row| yield row }
  end

  def bucket(at, scope)
    { at: at, scope: scope, requests: 0, bytes: 0, client_errors: 0, server_errors: 0 }
  end

  # A final flush at shutdown may overlap the regular maintenance worker.
  def tick(_pid = nil, now: Time.now.to_i)
    @worker.synchronize { maintain(now) }
  end

  def maintain(now)
    @countries.check_database
    cutoff = now - 86_400 * Integer(Store.settings.fetch('retention', 30)).clamp(1, 365)
    flush_errors
    prune(cutoff)
    RamEvents.flush
  end

  def prune(cutoff)
    Store.db[:nginx_errors].where { at < cutoff }.delete
    Store.db[:http_hours].where { at < cutoff }.delete
    AccessArchive.prune(cutoff)
  end

  # Only HTTP traffic for currently assigned services is included. This excludes
  # the management interface, health probes and unmatched default requests.
  def history(user, days: 1, now: Time.now.to_i)
    size, count = days == 7 ? [86_400, 7] : [3600, 24]
    first = (now / size - count + 1) * size
    groups = count.times.map { |i| bucket(first + size * i, nil) }
    allowed = Access.scope_labels(user).keys.grep(/\A(?:hosts|streams):/)
    dataset = Store.db[:http_hours].where(scope: allowed, at: first..now)
    dataset.each do |row|
      totals = groups[(row[:at] - first) / size]
      STATS.each { |key| totals[key] += row[key] }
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
