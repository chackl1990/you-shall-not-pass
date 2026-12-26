# frozen_string_literal: true

# One management process owns the configuration and one relay owns all
# listeners. The lock protects only control state, never SQL or blocking I/O.
class StreamControl
  PAUSE_TIMEOUT = 5

  # Treat missing checkbox defaults in older records like the editor does.
  # Only transport changes require a listener pause and a new TLS endpoint.
  def self.route(row)
    [row.fetch('enabled', true), row['incoming_port'].to_s, !!row['tcp'], !!row['udp'],
     row['target'].to_s.downcase, row['port'].to_s, !!row['stream_tls'], row['certificate_id']]
  end

  attr_reader :revision

  def initialize
    @guard = Mutex.new
    @changed = ConditionVariable.new
    @revision = [0, 0].freeze # listener configuration, access policy
    @pauses = {}
    @connections = {}
    @connection_groups = {}
    @wake = Queue.new
  end

  def notification=(pipe)
    @guard.synchronize do
      @pipe = pipe
      @applied = nil
      @changed.broadcast
    end
  end

  def wake
    @wake << true if @wake.empty?
    notify
  end

  def wait(revision)
    @wake.pop if revision.equal?(@revision)
  end

  def snapshot
    @guard.synchronize { [@revision, @pauses.values] }
  end

  def publish
    @guard.synchronize { advance }
  end

  # Permission changes never need to launch a relay or rebuild its routes.
  def recheck
    @guard.synchronize do
      @revision = [@revision.first, @revision.last + 1].freeze
      notify
    end
  end

  # The relay can only acknowledge a configuration after removing the
  # omitted listeners and closing their TCP and UDP flows. Keep the omission
  # across child restarts until the outer transaction commits or rolls back.
  def pause(db, id)
    token = Object.new
    db.after_commit(savepoint: true) { resume(token) }
    db.after_rollback(savepoint: true) { resume(token) }
    @guard.synchronize do
      @pauses[token] = id
      advance
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + PAUSE_TIMEOUT
      while @pipe && @applied != @revision.first
        left = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise ArgumentError, 'Stream pause was not confirmed. Change cancelled.' unless left.positive?
        @changed.wait(@guard, left)
      end
    end
  end

  def applied(revision)
    @guard.synchronize do
      return unless revision.first == @revision.first
      @applied = revision.first
      @changed.broadcast
    end
  end

  # Bounded by relay flow capacity. These are transient socket summaries,
  # not monitoring counters or logs; available even with monitoring disabled.
  def connection_open(fd, id, ip, generation, protocol, port, opened)
    @guard.synchronize do
      key = [id, ip, generation]
      @connections[fd] = key
      (@connection_groups[key] ||= {})[fd] = {protocol:protocol, port:port, opened:opened}.freeze
    end
  end

  def connection_close(fd)
    @guard.synchronize do
      key = @connections.delete(fd)
      if key
        group = @connection_groups.fetch(key)
        group.delete(fd)
        @connection_groups.delete(key) if group.empty?
      end
    end
  end

  def clear_connections
    @guard.synchronize do
      @connections.clear
      @connection_groups.clear
    end
  end

  def connections(id, ip, generation)
    @guard.synchronize { @connection_groups[[id, ip, generation]]&.values || [] }
  end

  private

  def resume(token)
    @guard.synchronize { advance if @pauses.delete(token) }
  end

  def advance
    @revision = [@revision.first + 1, @revision.last].freeze
    wake
  end

  def notify
    # A full pipe already has a pending notification.
    @pipe&.write_nonblock('.', exception: false)
  rescue IOError, Errno::EPIPE
    # Detach only after the supervisor has reaped the failed child.
    nil
  end
end
