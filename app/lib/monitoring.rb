# frozen_string_literal: true

require_relative 'isolation'

require_relative 'identity'
require_relative 'access'
require_relative 'angie_status'
require_relative 'angie_metrics'
require_relative 'live_traffic'
require_relative 'resource_stats'
require_relative 'updates'
require_relative 'maintenance'

# One process samples Angie independently of dashboard visitors and scrapers.
# Only the fixed allowlist below is exposed, including configured host names and numeric IDs.
class Monitoring
  PROBE_INTERVAL = LiveTraffic::PROBE_INTERVAL
  SECRET_FILE = '/run/secrets/metrics_token'
  TOKEN = /\A[A-Za-z0-9_-]{32,128}\z/
  TYPE = 'text/plain; version=0.0.4; charset=utf-8'
  ANGIE_STATUS = {
    active:   ['angie_connections_active', :gauge, 'Active client connections, including idle connections.'],
    reading:  ['angie_connections_reading', :gauge, 'Connections reading request headers.'],
    writing:  ['angie_connections_writing', :gauge, 'Connections writing responses.'],
    waiting:  ['angie_connections_waiting', :gauge, 'Idle client connections.'],
    accepted: ['angie_connections_accepted_total', :counter, 'Connections accepted by Angie.'],
    handled:  ['angie_connections_handled_total', :counter, 'Connections handled by Angie.'],
    requests: ['angie_http_listener_requests_total', :counter, 'HTTP requests on all Angie listeners, including monitoring.']
  }.freeze
  STATUS_CLASSES = ['Info (1xx)', 'Success (2xx)', 'Redirect (3xx)', 'Client-Error (4xx)', 'Server-Error (5xx)'].freeze
  TRAFFIC = {
    requests: ['http_requests_total', 'Logged HTTP responses for hosts and stream portals.'],
    received: ['http_request_bytes_total', 'HTTP request bytes including headers and body for hosts and stream portals.'],
    bytes: ['http_response_bytes_total', 'Logged response body bytes for hosts and stream portals.'],
    client_errors: ['http_client_errors_total', 'Logged HTTP 4xx responses for hosts and stream portals.'],
    server_errors: ['http_server_errors_total', 'Logged HTTP 5xx responses for hosts and stream portals.'],
    timed_requests: ['http_timed_requests_total', 'Service requests with a measured HTTP duration, excluding successful upgrades and recognized streams.'],
    duration_seconds: ['http_request_duration_seconds_total', 'Total measured HTTP duration in seconds, excluding successful upgrades and recognized streams.']
  }.freeze

  NO_RESPONSES = [0, 0, 0, 0, 0].freeze
  LIFECYCLE = Mutex.new

  class << self
    attr_reader :current

    def supervise(service, streams, portal_pid)
      @service, @streams, @portal_pid = service, streams, portal_pid
      configure
    end

    # Run after the settings transaction and the Angie reload succeeded.
    # A disabled installation never constructs a file tail or a sampler.
    def configure
      LIFECYCLE.synchronize do
        return unless @service
        @streams.enabled = Store.monitoring?
        if Store.monitoring?
          return if @current
          @service.capture_errors
          @current = new
          @current.start(@service.pid, @streams, @portal_pid)
        else
          @service.pause_errors
          retire(final: false)
          RamEvents.discard_logs
        end
      end
    end

    def portal_pid=(pid)
      LIFECYCLE.synchronize do
        @portal_pid = pid
        @current.portal_pid = pid if @current
      end
    end

    def restart_angie
      LIFECYCLE.synchronize { @service.restart_angie(@current) }
    end

    def shutdown
      LIFECYCLE.synchronize do
        @service = nil
        retire(final: true)
      end
    end

    def retire(final:)
      monitor = @current
      @current = nil
      monitor&.stop(final: final)
    end
    private :retire

    # Once a default mount is detected, keep requiring it until restart.
    # Removing it must never silently open an explicitly keyless local policy.
    def external_token?
      return true if ENV.key?('YSNP_METRICS_TOKEN_FILE') || @mounted_token
      File.lstat(SECRET_FILE)
      @mounted_token = true
    rescue Errno::ENOENT
      false
    rescue SystemCallError
      @mounted_token = true
    end

    def protected_scrape?(external = external_token?) = external || Store.metrics_key_required?

    # Re-read external secrets on each authorized attempt for live rotation.
    def token(external = external_token?)
      return Store.metrics_key unless external
      path = ENV.fetch('YSNP_METRICS_TOKEN_FILE', SECRET_FILE)
      return unless path.start_with?('/')
      File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
        next unless file.stat.file?
        value = file.binmode.read(132).to_s.chomp
        value if TOKEN.match?(value)
      end
    rescue Errno::EACCES
      # An atomic secret rotation can replace the inode in a Landlock rule.
      # Never grant all of /run/secrets or /tmp to support this case.
      Supervisor.rotated_token if Supervisor.connected? && Isolation.states[:management]
    rescue SystemCallError, IOError, ArgumentError
      nil
    end

    def authorized?(authorization)
      return false unless Store.monitoring?
      external = external_token?
      return true unless protected_scrape?(external)
      candidate = authorization.to_s[/\ABearer ([a-z0-9_-]{32,128})\z/i, 1]
      return false unless candidate
      expected = token(external)
      !!(expected && Identity.same?(candidate, expected))
    end
  end

  # Remember an automatic mount even if it vanishes before the first scrape.
  external_token?

  def initialize(traffic: LiveTraffic.new, status: AngieStatus, native: AngieMetrics)
    @traffic, @status, @native_reader = traffic, status, native
    @guard = Mutex.new
    @sampled_at = 0
  end

  attr_writer :pid, :portal_pid

  def start(angie, streams, portal_pid)
    @portal_pid = portal_pid
    @pid, @streams, @resources = angie, streams, ResourceStats.new
    @stop = Queue.new
    AccessArchive.start
    @sampler = periodic('monitoring', 1) { sample; next_delay }
    @logs = periodic('log-maintenance', 60) { Logbook.tick; 60 }
  end

  # Wake for the next due read rather than checking both clocks every second.
  def next_delay
    return 1 unless @read_at && @angie && @sampled_pid == @pid
    due = [@sampled_at + PROBE_INTERVAL, @read_at + @interval].min
    (due - Time.now.to_i).clamp(1, PROBE_INTERVAL)
  end
  private :next_delay

  def periodic(name, fallback)
    Thread.new do
      Thread.current.name = name
      until @stop.closed?
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        begin
          seconds = Store.monitoring? ? yield : fallback
        rescue StandardError => e
          seconds = fallback
          Logbook.management "#{name} failed (#{e.class})"
        end
        elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
        @stop.pop(timeout: [seconds - elapsed, 0.1].max)
      end
    end
  end
  private :periodic

  def stop(final:)
    @stop.close
    @sampler.join
    @logs.join
    # A switch-off flushes previously collected data without another read.
    finish_logs if final && Store.monitoring?
    @traffic.close
    Logbook.countries.close
    AccessArchive.stop
    Logbook.tick
    RamEvents.clear_recent unless final
  end

  def sample(now: Time.now.to_i)
    # Keep one-second log settings and backlog retries independent of probes.
    if !@angie || @sampled_pid != @pid || !(now - @sampled_at).between?(0, PROBE_INTERVAL - 1)
      sample_system(now, @pid)
    end
    interval = Logbook.log_interval
    if !@read_at || now < @read_at || now - @read_at >= interval || @interval != interval
      @interval = interval
      @read_at = now
      caught_up = @traffic.tick(now: now, interval: interval, hosts: Logbook.host_ids)
      # Angie can still be opening the log on the very first probe.
      @read_at = nil unless caught_up
      AccessArchive.schedule
      RamEvents.rotate(@pid, now) if @pid && caught_up
    end
  end

  def sample_system(now, pid)
    status = @status.read
    enabled = !!pid && Store.native_metrics?
    native = @native_reader.read if status && enabled
    @traffic.native_sample(enabled, native&.dig(:traffic), now) if pid
    @guard.synchronize { @sampled_at, @sampled_pid, @angie, @native = now, pid, status, native }
    return unless pid
    @system = @resources.sample(pid, public_pid: @portal_pid, relay_pid: @streams.pid)
    @system_at = now
    @protocols = @streams.sample
  end
  private :sample_system

  def finish_logs
    @traffic.tick(now: Time.now.to_i, interval: Logbook.log_interval, hosts: Logbook.host_ids)
  end

  def latest(now, native: false)
    @guard.synchronize do
      fresh = (now - @sampled_at).between?(0, LiveTraffic::PROBE_MAX_AGE)
      result = [@sampled_at, fresh ? @angie : nil]
      result << (fresh ? @native : nil) if native
      result
    end
  end

  def dashboard(user, now: Time.now.to_i)
    # Re-evaluate the user's assignments at request time, not at page load.
    scopes = Identity.service_scopes(user)
    scopes << 'default' if user['admin'] == true
    at, status, native = latest(now, native: true)
    hosts = {}
    traffic = @traffic.snapshot(scopes: scopes, now: now, hosts: hosts)
    data = {at: at, traffic: traffic, hosts: hosts}
    if user['admin'] == true
      countries = Logbook.countries.snapshot
      data[:angie] = native[:summary] if native
      data[:countries] = countries
      data[:tls_handshakes_rejected] = countries.sum { |_, counts| counts[:tls_rejected] }
      data[:restart_required] = !Maintenance.required.empty?
      data[:system] = @system if @system && status
      data[:protocols] = @protocols if @protocols && status
      data[:nginx] = status ? status.slice(:active, :reading, :writing, :waiting).merge(up: true) : {up: false}
    end
    data
  end

  # Cache only the exported fields. Never retain credentials or read PEMs on a scrape.
  def certificate_metrics(output, now)
    revision = Store.certificate_revision
    cache = @certificate_cache
    unless cache && cache.first.equal?(revision)
      rows = Store.all('certificates').map do |row|
        id = Integer(row.fetch('id'))
        label = "certificate_id=\"#{id}\",certificate_name=\"#{Logbook.metric_label(row['name'])}\""
        [label, row.slice('id', 'status', 'deferred', 'valid_from', 'expires_at')]
      end
      cache = @certificate_cache = [revision, rows]
    end
    rows = cache.last
    return if rows.empty?
    prefix = 'youshallnotpass_certificate'
    output << "# HELP #{prefix}_validity_days Original certificate lifetime in days.\n# TYPE #{prefix}_validity_days gauge\n"
    rows.each do |label, row|
      next unless row['valid_from'] && row['expires_at']
      output << "#{prefix}_validity_days{#{label}} #{((row['expires_at'] - row['valid_from']) / 86400.0).round(6)}\n"
    end
    output << "# HELP #{prefix}_remaining_days Days until expiry, negative after expiry.\n# TYPE #{prefix}_remaining_days gauge\n"
    rows.each do |label, row|
      next unless row['expires_at']
      output << "#{prefix}_remaining_days{#{label}} #{((row['expires_at'] - now) / 86400.0).round(6)}\n"
    end
    output << "# HELP #{prefix}_status Current certificate state, one for the active status.\n# TYPE #{prefix}_status gauge\n"
    rows.each do |label, row|
      state = Certificates.display_status(row).to_s.downcase.gsub(/[^a-z0-9_]+/, '_')
      state = 'expired' if state == 'ready' && row['expires_at'] && row['expires_at'] <= now
      output << "#{prefix}_status{#{label},status=\"#{state}\"} 1\n"
    end
  end
  private :certificate_metrics

  def prometheus(now: Time.now.to_i)
    at, status, native = latest(now, native: true)
    output = +''
    write = lambda do |name, type, help, value|
      output << "# HELP #{name} #{help}\n# TYPE #{name} #{type}\n#{name} #{value}\n"
    end
    write.call('youshallnotpass_update_available', :gauge,
               'Whether the stored update check reports an available application update.', Updates.state['available'] == true ? 1 : 0)
    write.call('youshallnotpass_landlock_available', :gauge, 'Whether the boot enforcement probe succeeded.', Isolation.available? ? 1 : 0)
    write.call('youshallnotpass_landlock_abi', :gauge, 'Landlock ABI reported at boot, zero if unavailable.', Isolation.abi)
    output << "# HELP youshallnotpass_landlock_enabled Landlock enforced by this running process. Idle processes are omitted.\n# TYPE youshallnotpass_landlock_enabled gauge\n"
    %i[management angie public relay gems updater].each do |process|
      enforced = Isolation.states[process]
      output << %(youshallnotpass_landlock_enabled{process="#{process}"} #{enforced ? 1 : 0}\n) unless enforced.nil?
    end
    write.call('youshallnotpass_public_seccomp_enabled', :gauge, 'Whether Ruby-Public reports its seccomp filter active.', Isolation.states[:seccomp] ? 1 : 0)
    certificate_metrics(output, now)
    countries = Logbook.countries.snapshot
    output << Logbook.countries.metrics(countries) unless countries.empty?
    write.call('youshallnotpass_tls_handshakes_rejected_total', :counter,
               'TLS handshakes explicitly rejected by the Angie default HTTPS server before HTTP.', countries.sum { |_, counts| counts[:tls_rejected] })
    write.call('angie_up', :gauge, 'Whether the latest private Angie status probe succeeded.', status ? 1 : 0)
    if status
      ANGIE_STATUS.each { |field, metadata| write.call(*metadata, status.fetch(field)) }
    end
    if Store.native_metrics?
      write.call('angie_native_metrics_up', :gauge, 'Whether the latest private native Angie API sample succeeded.', native ? 1 : 0)
      AngieMetrics.prometheus(native, Logbook.block_labels, output) if native
    end
    write.call('youshallnotpass_last_sample_timestamp_seconds', :gauge,
               'Unix timestamp of the most recent probe attempt.', at)
    ready = (now - at).between?(0, LiveTraffic::PROBE_MAX_AGE) && @traffic.snapshot(scopes: [], now: now)
    write.call('youshallnotpass_access_log_up', :gauge, 'Whether service log samples are current.', ready ? 1 : 0)
    if ready
      unassigned = @traffic.unassigned
      write.call('youshallnotpass_unassigned_http_requests_total', :counter,
                 'Logged HTTP requests handled by the Angie default site.', unassigned[:requests])
      write.call('youshallnotpass_unassigned_http_response_bytes_total', :counter,
                 'Response body bytes logged by the Angie default site.', unassigned[:bytes])
      name = 'youshallnotpass_unassigned_http_responses_total'
      output << "# HELP #{name} Default site responses by HTTP status class.\n# TYPE #{name} counter\n"
      LiveTraffic::CLASSES.each_with_index do |field, i|
        output << "#{name}{status_class=\"#{STATUS_CLASSES.fetch(i)}\"} #{unassigned.fetch(field)}\n"
      end
      name = 'youshallnotpass_host_http_responses_total'
      output << "# HELP #{name} Logged HTTP responses by configured host ID and status class.\n# TYPE #{name} counter\n"
      counters = @traffic.host_counts
      Logbook.host_names.each do |id, label|
        counts = counters[id] || NO_RESPONSES
        prefix = %(#{name}{host_id="#{id}",host_name="#{label}",status_class=")
        counts.each_with_index do |count, i|
          output << prefix << STATUS_CLASSES.fetch(i) << '"} ' << (count.zero? ? '0' : count.to_s) << "\n"
        end
      end
      name = 'youshallnotpass_http_blocked_requests_total'
      output << "# HELP #{name} HTTP requests blocked by the gateway by scope, reason and Angie status.\n# TYPE #{name} counter\n"
      labels = Logbook.block_labels
      @traffic.blocked_counts.each do |scope, counters|
        label = labels[scope]
        next unless label
        counters.each do |(code, reason), count|
          output << %(#{name}{#{label},reason="#{reason}",status="#{code}"} #{count}\n)
        end
      end
      totals = @traffic.totals
      TRAFFIC.each do |field, (suffix, help)|
        write.call("youshallnotpass_#{suffix}", :counter, help, totals.fetch(field))
      end
    end
    # Process counters come from the kernel, independently of stub_status.
    if @system_at && (now - @system_at).between?(0, LiveTraffic::PROBE_MAX_AGE)
      @system.each do |field,value|
        name = field.to_s.sub(/\Anginx_/, 'angie_')
        kind = name.end_with?('_total') ? :counter : :gauge
        write.call("youshallnotpass_#{name}", kind, name.tr('_',' '), value)
      end
    end
    if status
      (@protocols || {}).each do |protocol,row|
        row.each do |field,value|
          next if field.to_s.end_with?('_bps')
          kind = field == :active ? :gauge : :counter
          write.call("youshallnotpass_#{protocol}_#{field}",kind,"Relay #{protocol} #{field.to_s.tr('_',' ')}",value)
        end
      end
    end
    output
  end
end
