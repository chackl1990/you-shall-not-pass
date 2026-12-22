# frozen_string_literal: true

require 'digest'
require 'json'
require 'time'
require_relative 'logbook'

# Process-lifetime traffic totals and a separate, scope-filtered live window.
# No history queries, per-client dimensions or database writes.
class LiveTraffic
  WINDOW = 10
  STALE_AFTER = 2
  LOW_CLASSES = %i[info success redirect].freeze
  MAX_TAILS = 3
  MAX_SCOPES_PER_SECOND = 4096
  SCOPE = /\A(?:hosts|streams):[1-9][0-9]{0,18}\z/
  EMPTY = { requests: 0, bytes: 0, client_errors: 0, server_errors: 0,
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
      chunk.each_line.with_index do |part, index|
        break if index >= MAX_LINES
        @position += part.bytesize
        @discard ||= @fragment.bytesize + part.bytesize > MAX_LINE
        @fragment << part unless @discard
        next unless part.end_with?("\n")
        yield @fragment unless @discard
        @discard = false
        @fragment = +''.b
      end
      @anchor = anchor
      @position == size
    end

    private

    def reset(offset)
      @position = offset
      @fragment = +''.b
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
    @window = WINDOW
    @interval = 1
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

  def tick(now:, interval: 1, hosts: nil)
    @guard.synchronize do
      return if @closed
      @interval = interval
      @window = [WINDOW, interval].max
      if hosts
        @host_counts = hosts.to_h { |id| [id, @host_counts[id] || Array.new(5, 0)] }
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

  def totals = @guard.synchronize { @totals.dup }

  def snapshot(scopes:, now:, hosts: nil)
    @guard.synchronize do
      return unless @last_tick && now.between?(@last_tick, @last_tick + @interval - 1 + STALE_AFTER)
      now = @last_tick # Never include seconds that were incomplete at sampling.
      return if @overflow_at && @overflow_at >= now - @window
      result = EMPTY.dup
      allowed = scopes.uniq
      if hosts
        allowed.each do |scope|
          hosts[scope] = {requests:0, bytes:0, info:0, success:0, redirect:0, client_errors:0, server_errors:0} if scope.start_with?('hosts:')
        end
      end
      @buckets.each do |at, bucket|
        next unless at >= now - @window && at < now
        allowed.each do |scope|
          sample = bucket[scope]
          next unless sample
          EMPTY.each_key { |key| result[key] += sample[key] }
          if (host = hosts&.[](scope))
            host.each_key { |key| host[key] += sample.fetch(key, 0) }
          end
        end
      end
      n = result[:timed_requests]
      {
        requests_per_second: result[:requests].fdiv(@window),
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
    row = JSON.parse(line, max_nesting: 8)
    scope, time, status, bytes, duration = row.values_at('scope', 'time', 'status', 'bytes', 'duration')
    return unless scope.is_a?(String)
    return unless status.is_a?(Integer) && status.between?(100, 599)
    return unless bytes.is_a?(Integer) && bytes.between?(0, 2**53)
    return unless time.is_a?(String) && time.bytesize <= 40
    at = time.match?(/\A[0-9]{10}\.[0-9]{3}\z/) ? time.to_i : Time.iso8601(time).to_i
    # Reading the private status socket and log can cross a second boundary.
    return if at > now + 1
    RamEvents.record(row, at) if @events
    return unless SCOPE.match?(scope)
    duration = nil unless duration.is_a?(Numeric) && duration.finite? && duration.between?(0, 2**53)
    if scope.start_with?('hosts:') && (counts = @host_counts[scope[6..].to_i])
      counts[status / 100 - 1] += 1
    end
    add(@totals, status, bytes, duration)
    return if at < now - @window
    bucket = @buckets[at] ||= {}
    if bucket.length >= MAX_SCOPES_PER_SECOND && !bucket.key?(scope)
      @overflow_at = [at, @overflow_at || at].max
      return
    end
    sample = bucket[scope] ||= EMPTY.dup
    add(sample, status, bytes, duration)
    if status < 400
      field = LOW_CLASSES[status / 100 - 1]
      sample[field] = sample.fetch(field, 0) + 1
    end
  rescue JSON::ParserError, ArgumentError, RangeError
    nil
  end

  def add(sample, status, bytes, duration)
    sample[:requests] += 1
    sample[:bytes] += bytes
    sample[:client_errors] += 1 if status.between?(400, 499)
    sample[:server_errors] += 1 if status >= 500
    return unless duration
    sample[:timed_requests] += 1
    sample[:duration_seconds] += duration
  end
end
