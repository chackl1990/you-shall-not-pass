# frozen_string_literal: true

require 'digest'
require 'json'
require 'time'
require_relative 'logbook'

# Process-lifetime traffic totals and a separate, scope-filtered live window.
# No history queries, per-client dimensions or database writes.
class LiveTraffic
  WINDOW = 10
  PROBE_INTERVAL = 5
  PROBE_MAX_AGE = PROBE_INTERVAL + 1
  STALE_AFTER = 2
  CLASSES = %i[info success redirect client_errors server_errors].freeze
  # The exact scalar format emitted by Proxy.preview. Accept only canonical
  # JSON tokens here. Older configs, escaped fields and other layouts go
  # through the regular JSON parser below.
  ANGIE_LINE = /
    \A\{"scope":"(admin|metrics|default|(?:hosts|streams):[1-9]\d{0,18})",
    "ip":"([0-9a-fA-F.:]{2,45})?",
    "time":"(\d{10})\.\d{3}",
    "method":"([A-Z]{1,16})?",
    "bytes":(0|[1-9]\d{0,15}),
    "duration":((?:0|[1-9]\d{0,11})\.\d{3}),
    "status":([1-5]\d{2})(?:,"url":"([^"\\]+)?")?(?:,"gateway":([01]))?(?:,"received":(0|[1-9]\d{0,15}))?(?:,"source":"(#{AccessArchive::SOURCE_PATTERN})?")?
    (?:,"scheme":"(#{AccessArchive::PROTOCOL_PATTERN})")?(?:,"block":"([a-z_]{1,32})?")?(?:,"long_lived":([01]))?\}\n\z
  /x
  RESPONSE_FIELDS = {requests:0, info:0, success:0, redirect:0, client_errors:0, server_errors:0, received:0, bytes:0}.freeze
  MAX_NUMBER = 2**53
  MAX_TAILS = 3
  MAX_SCOPES_PER_SECOND = 4096
  SCOPE = /\A(?:hosts|streams):[1-9][0-9]{0,18}\z/
  EMPTY = { requests: 0, bytes: 0, received: 0, client_errors: 0, server_errors: 0,
            timed_requests: 0, duration_seconds: 0.0 }.freeze

  # Retain an open descriptor across a rename to collect writes from old
  # workers without listing archives. Only the unfinished line is buffered.
  class Tail
    MAX_BYTES = 1_048_576
    MAX_LINE = 8192
    MAX_LINES = 8192
    attr_reader :id
    attr_accessor :retired_at

    def initialize(path, cold:)
      @io = File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK)
      stat = @io.stat
      raise IOError unless stat.file?
      @id = [stat.dev, stat.ino]
      reset(cold ? stat.size : 0)
    rescue IOError, SystemCallError
      @io&.close
      raise
    end

    def close = @io.close

    def consume
      size = @io.size
      # Detect copy-truncate even if a replacement grew beyond the old EOF.
      reset(0) if size < @position || anchor != @anchor
      return true if size == @position

      chunk = @io.pread([MAX_BYTES, size - @position].min, @position)
      remaining = MAX_LINES
      chunk.each_line do |part|
        break if remaining.zero?
        remaining -= 1
        @position += part.bytesize
        if @discard || part.bytesize > MAX_LINE || (@fragment && @fragment.bytesize + part.bytesize > MAX_LINE)
          @discard = !part.end_with?("\n")
          @fragment = nil
        elsif part.end_with?("\n")
          yield(@fragment ? @fragment << part : part)
          @fragment = nil
        else
          (@fragment ||= +''.b) << part
        end
      end
      @anchor = anchor
      @position == size
    end

    private

    def reset(offset)
      @position = offset
      @fragment = nil
      @discard = offset.positive? && @io.pread(1, offset - 1) != "\n"
      @anchor = anchor
    end

    def anchor
      return if @position.zero?
      count = [@position, 192].min
      Digest::SHA256.digest(@io.pread(count, @position - count))
    end
  end

  def initialize(events: RamEvents.active?)
    @events = events
    @path = Logbook.active
    @guard = Mutex.new
    @host_counts = {}
    @counts_by_scope = {}
    @blocked = {}
    @block_labels = Logbook.block_labels
    @window = WINDOW
    @interval = 1
    @unassigned = RESPONSE_FIELDS.dup
    @totals = EMPTY.dup
    @buckets = {}
    @tails = []
    active_tail(cold: true)
  end

  def close
    @guard.synchronize do
      @tails.each(&:close)
      @tails.clear
      @buckets.clear
      @last_tick = nil
      @closed = true
    end
  end

  def host_counts
    @guard.synchronize { @host_counts.transform_values(&:dup) }
  end

  def blocked_counts
    @guard.synchronize { @blocked.transform_values(&:dup) }
  end

  # Native cumulative counters are shared across workers. Only the sampler
  # computes deltas. A missing sample leaves a gap instead of replaying logs.
  def native_sample(enabled, rows, now)
    @guard.synchronize do
      if @native_mode != enabled
        @native_mode = enabled
        @last_native = nil
        @buckets.clear
        @totals = EMPTY.dup
        @unassigned = RESPONSE_FIELDS.dup
        @host_counts.clear
        @counts_by_scope.clear
      end
      return unless enabled
      @native_ok = !!rows
      return unless rows
      @native_at = now
      @buckets.delete_if { |at, _| !at.between?(now - @window, now) }
      return if rows.equal?(@last_native)
      @totals = EMPTY.dup
      @unassigned = RESPONSE_FIELDS.dup
      @host_counts = {}
      bucket = {}
      rows.each do |scope, row|
        if scope == 'default'
          @unassigned = row.slice(*RESPONSE_FIELDS.keys)
        else
          EMPTY.each_key { |key| @totals[key] += row[key] }
          @host_counts[scope.delete_prefix('hosts:').to_i] = row.values_at(*CLASSES) if scope.start_with?('hosts:')
        end
        previous = @last_native&.[](scope)
        next unless @last_native
        next if previous && row[:requests] == previous[:requests] && row[:bytes] == previous[:bytes]
        delta = row.dup
        if previous
          row.each do |field, n|
            before = previous.fetch(field, 0)
            delta[field] = n - before if n >= before
          end
        end
        bucket[scope] = delta
      end
      @last_native = rows
      @buckets[now-1] = bucket unless bucket.empty?
    end
  end

  def tick(now:, interval: 1, hosts: nil)
    @guard.synchronize do
      return if @closed
      @interval = interval
      @window = [WINDOW, interval].max
      unless @block_labels.equal?(Logbook.block_labels)
        @block_labels = Logbook.block_labels
        @blocked.delete_if { |scope, _| !@block_labels.key?(scope) }
      end
      if hosts && !@native_mode
        @host_counts = hosts.to_h { |id| [id, @host_counts[id] || Array.new(5, 0)] }
        @counts_by_scope = @host_counts.transform_keys { |id| "hosts:#{id}" }
      end
      active = active_tail(cold: false)
      @buckets.delete_if { |at, _| !at.between?(now - @window, now) }
      caught_up = !active.nil?
      @tails.delete_if do |tail|
        tail.retired_at ||= now unless tail == active
        if tail.retired_at && now - tail.retired_at >= @window + interval - 1
          tail.close
          next true
        end
        # Drain a batch in bounded chunks without allocating a full log file.
        drained = [interval, 32].min.times.any? { tail.consume { |line| record(line, now) } }
        caught_up = false unless drained
        false
      rescue IOError, SystemCallError
        tail.close
        caught_up = false
        true
      end
      @last_tick = caught_up ? now : nil
    end
  end

  def unassigned = @guard.synchronize { @unassigned.dup }
  def totals = @guard.synchronize { @totals.dup }

  def snapshot(scopes:, now:, hosts: nil)
    @guard.synchronize do
      return unless @last_tick && now.between?(@last_tick, @last_tick + @interval - 1 + STALE_AFTER)
      return if @native_mode && (!@native_ok || !(now - @native_at).between?(0, PROBE_MAX_AGE))
      now = @native_mode ? @native_at : @last_tick
      return if @overflow_at && @overflow_at >= now - @window
      result = EMPTY.dup
      allowed = scopes.uniq
      if hosts
        allowed.each do |scope|
          hosts[scope] = RESPONSE_FIELDS.dup if scope == 'default' || scope.start_with?('hosts:')
        end
      end
      @buckets.each do |at, bucket|
        next unless at >= now - @window && at < now
        allowed.each do |scope|
          sample = bucket[scope]
          next unless sample
          # Default-site responses have their own row, outside assigned service rates.
          EMPTY.each_key { |key| result[key] += sample[key] } unless scope == 'default'
          if (host = hosts&.[](scope))
            host.each_key { |key| host[key] += sample.fetch(key, 0) }
          end
        end
      end
      n = result[:timed_requests]
      {
        requests_per_second: result[:requests].fdiv(@window),
        received_per_second: result[:received].fdiv(@window),
        bytes_per_second: result[:bytes].fdiv(@window),
        client_errors: result[:client_errors], server_errors: result[:server_errors],
        average_ms: n.positive? ? (result[:duration_seconds] * 1000 / n).round(3) : nil,
        window_seconds: @window
      }
    end
  end

  private

  def active_tail(cold:)
    stat = File.lstat(@path)
    return unless stat.file?
    current = @tails.find { |tail| tail.id == [stat.dev, stat.ino] }
    current ||= Tail.new(@path, cold: cold)
    current.retired_at = nil
    @tails.delete(current)
    @tails.unshift(current)
    @tails.pop.close while @tails.size > MAX_TAILS
    current
  rescue IOError, SystemCallError
    nil
  end

  def record(line, now)
    return unless line.start_with?('{')
    if ANGIE_LINE =~ line
      received = $10.to_i
      return if received > MAX_NUMBER
      bytes = $5.to_i
      at = $3.to_i
      return if bytes > MAX_NUMBER || at > now + 1
      # Long captured strings can share the entire input chunk. Detach
      # unusually long scopes before using them as window or history keys.
      scope = $1
      scope = +''.b << scope if scope.bytesize > 20
      status = $7.to_i
      blocked = count_block(scope, status, $11, $13) if $13
      return if scope == 'metrics'
      peer = $2
      if @events
        # Anonymous lines still contribute to counters. Do not materialize
        # display fields and protocol strings without a peer to log.
        RamEvents.http(scope, at, status, bytes, peer, peer && $4, peer && $8, received,
                       peer && $11, peer && $12, blocked)
      end
      return if scope == 'admin' || (@native_mode && scope != 'default' && status < 400)
      duration = $6.to_f unless status == 101 || $14 == '1'
      tally(scope, at, status, bytes, duration, now, peer, $9 == '1', received)
      return
    end

    row = JSON.parse(line, max_nesting: 8)
    scope, time, status, bytes, duration = row.values_at('scope', 'time', 'status', 'bytes', 'duration')
    return unless scope.is_a?(String)
    return unless status.is_a?(Integer) && status.between?(100, 599)
    return unless bytes.is_a?(Integer) && bytes.between?(0, MAX_NUMBER)
    return unless time.is_a?(String) && time.bytesize <= 40
    at = time.match?(/\A[0-9]{10}\.[0-9]{3}\z/) ? time.to_i : Time.iso8601(time).to_i
    # Reading the private status socket and log can cross a second boundary.
    return if at > now + 1
    received = row.fetch('received', 0)
    return unless received.is_a?(Integer) && received.between?(0, MAX_NUMBER)
    count_block(scope, status, row['source'], row['block']) if row['block']
    RamEvents.record(row, at) if @events
    return unless scope == 'default' || SCOPE.match?(scope)
    duration = nil if status == 101 || row['long_lived'] == 1
    duration = nil unless duration.is_a?(Numeric) && duration.finite? && duration.between?(0, MAX_NUMBER)
    tally(scope, at, status, bytes, duration, now, row['ip'], row['gateway'] == 1, received)
  rescue JSON::ParserError, ArgumentError, RangeError
    nil
  end

  # Count independently of client details and persistence. Restrict key
  # space to configured services, system scopes and fixed policy outcomes.
  def count_block(scope, status, source, reason)
    key = RamEvents.block_key(scope, status, source, reason)
    if key && @block_labels.key?(scope)
      bucket = @blocked[scope] ||= Hash.new(0)
      bucket[key] += 1
    end
    key
  end

  def tally(scope, at, status, bytes, duration, now, peer, gateway_failure, received)
    index = status / 100 - 1
    if scope == 'default'
      Logbook.countries&.record(:unassigned_http, peer)
      return if @native_mode
      @unassigned[:requests] += 1
      @unassigned[:received] += received
      @unassigned[:bytes] += bytes
      @unassigned[CLASSES[index]] += 1
    else
      if index >= 3 && !gateway_failure && scope.start_with?('hosts:')
        Logbook.countries&.record(index == 3 ? :host_4xx : :host_5xx, peer)
      end
      return if @native_mode
      counts = @counts_by_scope[scope]
      counts[index] += 1 if counts
      add(@totals, index, bytes, duration, received)
    end
    return if at < now - @window
    bucket = @buckets[at] ||= {}
    if bucket.length >= MAX_SCOPES_PER_SECOND && !bucket.key?(scope)
      @overflow_at = [at, @overflow_at || at].max
      return
    end
    sample = bucket[scope] ||= EMPTY.dup
    add(sample, index, bytes, duration, received)
    if index < 3
      field = CLASSES[index]
      sample[field] = sample.fetch(field, 0) + 1
    end
  end

  def add(sample, index, bytes, duration, received)
    sample[:requests] += 1
    sample[:received] += received
    sample[:bytes] += bytes
    sample[CLASSES[index]] += 1 if index >= 3
    return unless duration
    sample[:timed_requests] += 1
    sample[:duration_seconds] += duration
  end
end
