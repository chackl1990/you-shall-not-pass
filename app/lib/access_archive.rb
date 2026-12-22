# frozen_string_literal: true

require_relative 'store'

require 'time'
require 'tmpdir'
require 'digest/sha2'

# One private, append-only text file per UTC day. The network and monitoring
# threads only queue normalized events. They never wait for the filesystem.
module AccessArchive
  extend self
  LIMIT = 65_536
  BATCH = 4096
  MAX_READ = 4 * 1024 * 1024
  FILE_NAME = /\A\d{4}-\d\d-\d\d(?:-legacy-[a-f0-9]{64})?\.log\z/
  LINE = /\A(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) ((?:hosts|streams):[1-9]\d{0,18}) ([a-fA-F0-9.:]{2,45}) ([A-Z]{2,12}) (\d{1,3}) (\d{1,20})\n\z/

  def setup
    @root = File.join(Store.data, 'access-logs')
    @cutoff = Time.now.to_i - 86_400 * Integer(Store.settings.fetch('retention', 30)).clamp(1, 365)
    @pruned = nil
    migrate if Store.db.table_exists?(:access_events)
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
    return if rows.empty?
    directory(create: true)
    rows.each_slice(BATCH) { |batch| write_batch(@root, batch) }
  rescue SystemCallError, IOError, ArgumentError => e
    Logbook.management "Access log write failed (#{e.class}). Events may be missing. Check disk space and permissions."
  end

  def directory(create: false)
    Dir.mkdir(@root, 0o700) if create && !File.exist?(@root)
    stat = File.lstat(@root)
    raise IOError unless stat.directory? && stat.owned? && (stat.mode & 0o077).zero?
    true
  rescue Errno::ENOENT
    raise if create
    false
  end

  def open_log(path, write: false)
    mode = write ? File::WRONLY | File::CREAT | File::APPEND : File::RDONLY
    File.open(path, mode | File::NOFOLLOW | File::NONBLOCK, 0o600) do |file|
      stat = file.stat
      raise IOError unless stat.file? && stat.owned? && stat.nlink == 1 && (stat.mode & 0o077).zero?
      yield file.binmode
    end
  end

  def write_batch(root, rows)
    buffers = {}
    last = stamp = buffer = nil
    rows.each do |row|
      at = row.fetch('at')
      if last != at
        last = at
        stamp = Time.at(at).utc.iso8601
        buffer = buffers[stamp[0,10]] ||= +''.b
      end
      line = "#{stamp} #{row['scope']} #{row['ip']} #{row['method']} #{row['status']} #{row['bytes']}\n"
      raise ArgumentError unless LINE.match?(line)
      buffer << line
    end
    buffers.each do |day, buffer|
      open_log(File.join(root, "#{day}.log"), write: true) { |file| file.write(buffer) }
    end
  end

  # A retry after interruption produces the same names without appending
  # duplicates. Keep the old table until every exported file is durable.
  def migrate
    events = Store.db[:access_events]
    unless events.empty?
      directory(create: true)
      Dir.mktmpdir('.export-', @root) do |work|
        events.order(:id).each_slice(BATCH) do |rows|
          write_batch(work, rows.map { |row| row.transform_keys(&:to_s) })
        end
        Dir.each_child(work) do |name|
          file = File.join(work, name)
          open_log(file, write: true, &:fsync)
          digest = Digest::SHA256.file(file).hexdigest
          File.rename(file, File.join(@root, "#{name.delete_suffix('.log')}-legacy-#{digest}.log"))
        end
        File.open(@root, &:fsync)
      end
    end
    Store.db.drop_table(:access_events)
  rescue SystemCallError, IOError, Sequel::Error, ArgumentError, RangeError => e
    Logbook.management "Access log export failed (#{e.class}). Previous database rows retained for retry at startup."
  end
  private :directory, :open_log, :write_batch, :migrate

  def prune(cutoff)
    @cutoff = cutoff
    day = cutoff.div(86_400)
    return if day == @pruned
    if directory
      oldest = Time.at(cutoff).utc.strftime('%F')
      Dir.each_child(@root) do |name|
        next unless FILE_NAME.match?(name) && name[0,10] < oldest
        path = File.join(@root, name)
        File.unlink(path) if File.lstat(path).file?
      end
    end
    @pruned = day
  rescue SystemCallError, IOError => e
    Logbook.management "Access log retention failed (#{e.class}). Check directory permissions."
  end

  # Read complete lines backwards, with bounded memory even on a busy server.
  # An incomplete tail is ignored until the next refresh.
  def reverse_lines(file, budget)
    offset = file.size
    suffix = +''.b
    while offset.positive? && budget.positive?
      size = [offset, budget, 64 * 1024].min
      offset -= size
      budget -= size
      block = file.pread(size, offset)
      break unless block.bytesize == size
      lines = (block << suffix).lines
      suffix = offset.zero? ? +''.b : lines.shift
      suffix = +''.b if suffix.bytesize > 160
      lines.reverse_each { |line| yield line }
    end
    budget
  end
  private :reverse_lines

  def recent(user, scopes, scope:, ip:)
    return [] unless directory
    allowed = scopes.to_h { |key| [key, true] } unless user['admin']
    return [] if allowed && !scope.empty? && !allowed.key?(scope)
    marker = " #{scope} " unless scope.empty?
    oldest = Time.at(@cutoff).utc.strftime('%F')
    last_stamp = at = nil
    rows = []
    budget = MAX_READ
    Dir.children(@root).grep(FILE_NAME).sort.reverse_each do |name|
      break if budget.zero? || name[0,10] < oldest
      open_log(File.join(@root, name)) do |file|
        budget = reverse_lines(file, budget) do |line|
          next if marker && !line.include?(marker)
          next unless ip.empty? || line.include?(ip)
          match = LINE.match(line)
          next unless match && (scope.empty? || match[2] == scope)
          next if allowed && !allowed.key?(match[2])
          next unless match[3].include?(ip)
          if last_stamp != match[1]
            begin
              at = Time.iso8601(match[1]).to_i
              last_stamp = match[1]
            rescue ArgumentError
              next
            end
          end
          next if at < @cutoff
          rows << {'at'=>at, 'scope'=>match[2], 'ip'=>match[3], 'method'=>match[4],
                   'status'=>match[5].to_i, 'bytes'=>match[6].to_i}
          return rows if rows.size == 500
        end
      end
    rescue Errno::ENOENT
      next # A concurrent retention pass removed an expired day.
    end
    rows
  end
end
