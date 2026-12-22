# frozen_string_literal: true

require_relative 'store'

# Only normalized RAM events reach the archive. Keep SQLite and backpressure
# off the monitoring and stream threads, including when a disk fills up.
module AccessArchive
  extend self
  FIELDS = %i[at scope ip method status bytes].freeze
  KEYS = FIELDS.map(&:to_s).freeze
  LIMIT = 65_536
  BATCH = 4096

  def setup
    Store.db.create_table?(:access_events) do
      primary_key :id
      Integer :at, null: false, index: true
      String :scope, null: false, index: true
      String :ip, null: false
      String :method, null: false
      Integer :status, null: false
      Integer :bytes, null: false
    end
    @guard = Mutex.new
    @pending = []
    @dropped = 0
    @since = {}.freeze
    @wakeup = SizedQueue.new(1)
  end

  def configure(scopes, startup: false, now: Time.now.to_i)
    # Event timestamps have second precision. Never backfill the RAM ring
    # or unparsed input from before the administrator enabled persistence.
    previous = @since
    @since = scopes.to_h { |scope| [scope, previous.fetch(scope, startup ? 0 : now + 1)] }.freeze
  end

  def enabled? = @since && !@since.empty?

  def append(row)
    since = @since[row['scope']]
    return unless since && row['at'] >= since
    @guard.synchronize do
      if @pending.size < LIMIT
        @pending << row
        schedule if (@pending.size % BATCH).zero?
      else
        @dropped += 1
      end
    end
  end

  def schedule
    return if !@pending || @pending.empty? || @wakeup.closed?
    @wakeup.push(true, true)
  rescue ThreadError
    # A pending wakeup will also collect this batch.
    nil
  end

  def start
    @wakeup = SizedQueue.new(1) if @wakeup.closed?
    @writer = Thread.new do
      Thread.current.name = "access-archive"
      flush while @wakeup.pop
    end
  end

  def stop
    @wakeup.close
    @writer&.join
    @writer = nil
    flush
  end

  def flush
    rows, dropped = @guard.synchronize do
      batch = [@pending, @dropped]
      @pending = []
      @dropped = 0
      batch
    end
    Logbook.management "Saved access buffer full. Skipped #{dropped} events." if dropped.positive?
    written = 0
    rows.each_slice(BATCH) do |batch|
      Store.db.transaction(mode: :immediate) do
        batch.each_slice(128) do |slice|
          Store.db[:access_events].import(FIELDS, slice.map { |row| row.values_at(*KEYS) })
        end
      end
      written += batch.size
    end
  rescue Sequel::Error, SystemCallError => e
    Logbook.management "Failed to save #{rows.size - written} access events (#{e.class}). Check disk space and permissions."
  end

  def recent(user, scopes, scope:, ip:)
    query = Store.db[:access_events]
    query = query.where(scope: scopes) unless user['admin']
    query = query.where(scope: scope) unless scope.empty?
    query = query.where(Sequel.function(:instr, :ip, ip) > 0) unless ip.empty?
    query.select(*FIELDS).reverse_order(:id).limit(500).map { |row| row.transform_keys(&:to_s) }
  end
end
