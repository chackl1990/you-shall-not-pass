# frozen_string_literal: true

require 'json'
require 'digest'
require 'securerandom'
require 'ipaddr'
require 'time'
require_relative 'store'
require_relative 'ram_events'

# Capture only the minimum fields needed by the console. Nginx diagnostic
# text can include request lines, auth information and local file names.
module Logbook
  extend self
  SCOPE = /\A(?:admin|default|(?:hosts|streams):[1-9]\d{0,18})\z/
  METHODS = %w[GET HEAD POST PUT DELETE OPTIONS CONNECT TRACE PATCH COPY LOCK MKCOL MOVE PROPFIND PROPPATCH UNLOCK].freeze
  STATS = %i[requests client_errors server_errors bytes].freeze
  ERROR_CLASSES = {
    /upstream timed out/i => 'Upstream timeout',
    /connect\(\) failed.*connecting to upstream|no live upstreams/i => 'Upstream unavailable',
    /upstream (?:prematurely closed|sent|response)|reading response header from upstream/i => 'Upstream response error',
    /ssl|certificate|handshake/i => 'TLS error',
    /access forbidden by rule/i => 'Access denied by rule',
    /client intended to send too large/i => 'Request exceeds size limit',
    /client sent invalid|client closed/i => 'Client request error',
    /too many open files|worker_connections|no space left/i => 'Resource limit',
    /bind\(\) .* failed|address already in use/i => 'Listener unavailable',
    /configuration file|directive|syntax/i => 'Configuration error',
    /permission denied/i => 'File or socket permission error'
  }.freeze

  def setup
    @worker = Mutex.new
    @guard = Mutex.new
    @pending = Hash.new(0)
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
    RamEvents.reset
  end

  # Drain the master's stderr without blocking on the database. Only a fixed
  # category, severity and minute reach the pending buffer and SQLite.
  def consume(io)
    while (line = io.gets(8192))
      line = line.b
      severity = line[/\A(?:\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d |nginx: )\[(warn|error|crit|alert|emerg)\]/, 1]
      next unless severity
      category = ERROR_CLASSES.find { |pattern, _| pattern.match?(line) }&.last || 'Other Nginx diagnostic'
      key = [Time.now.to_i / 60 * 60, severity, category]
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
    Store.db[:nginx_errors].reverse_order(:at).limit(500).all.map { |r| r.transform_keys(&:to_s) }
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
    cutoff = now - 86_400 * Integer(Store.settings.fetch('retention', 30)).clamp(1, 365)
    flush_errors
    Store.db[:nginx_errors].where { at < cutoff }.delete
    Store.db[:http_hours].where { at < cutoff }.delete
    RamEvents.flush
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
