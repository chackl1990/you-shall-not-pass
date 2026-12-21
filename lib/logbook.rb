# frozen_string_literal: true

require 'json'
require 'digest'
require 'securerandom'
require 'ipaddr'
require 'time'
require_relative 'store'

# Capture only the minimum fields needed by the console. Nginx diagnostic
# text can include request lines, auth information and local file names.
module Logbook
  extend self
  ROTATE_SIZE = 16 * 1024 * 1024
  TAIL_LIMIT = 2 * 1024 * 1024
  ARCHIVE = /\Aaccess-\d{8}T\d{6}-[a-f0-9]{12}\.log\z/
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
    Store.db.create_table?(:http_offsets) do
      String :file_id, primary_key: true
      Integer :opened, null: false
      Integer :position, null: false
      String :signature, null: false
    end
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

  def directory = File.join(Store.data, 'nginx')
  def active = File.join(directory, 'access.log')

  def archives
    return [] unless File.directory?(directory)
    Dir.children(directory).grep(ARCHIVE).sort.reverse.filter_map do |name|
      file = File.join(directory, name)
      file if File.lstat(file).file?
    rescue Errno::ENOENT
      nil
    end
  end

  # An allowlist projection also protects displays of historical files that
  # contained extra attributes. Host text and URI are never shown.
  def project(line)
    row = JSON.parse(line)
    return unless row.is_a?(Hash) && row['scope'].is_a?(String) && SCOPE.match?(row['scope'])
    at = Time.iso8601(row.fetch('time')).to_i
    ip = row.fetch('ip')
    return unless ip.is_a?(String) && ip.match?(/\A[\da-fA-F.:]+\z/)
    status = row['status']
    bytes = row['bytes']
    {
      'at' => at, 'scope' => row['scope'], 'ip' => IPAddr.new(ip).to_s,
      'method' => METHODS.include?(row['method']) ? row['method'] : 'OTHER',
      'status' => status.is_a?(Integer) && status.between?(100, 599) ? status : nil,
      'bytes' => bytes.is_a?(Integer) && bytes.between?(0, 2**53) ? bytes : 0
    }
  rescue JSON::ParserError, KeyError, TypeError, ArgumentError
    nil
  end

  def recent_http
    return enum_for(__method__) unless block_given?
    budget = TAIL_LIMIT
    ([active] + archives).each do |path|
      break if budget <= 0
      next unless File.lstat(path).file?
      File.open(path, File::RDONLY | File::NOFOLLOW) do |file|
        start = [file.size - budget, 0].max
        file.seek(start)
        chunk = file.read(budget).to_s
        budget -= chunk.bytesize
        lines = chunk.lines
        lines.shift if start.positive?
        lines.reverse_each do |line|
          next unless line.end_with?("\n")
          row = project(line)
          yield row if row
        end
      end
    rescue Errno::ENOENT, Errno::ELOOP
      next
    end
  end

  def bucket(at, scope)
    { at: at, scope: scope, requests: 0, bytes: 0, client_errors: 0, server_errors: 0 }
  end

  # Commit counts and the corresponding input offset together. Following the
  # inode across rename catches trailing writes from old Nginx workers.
  def aggregate(path, now, cutoff)
    return unless File.lstat(path).file?
    File.open(path, File::RDONLY | File::NOFOLLOW) do |file|
      stat = file.stat
      return if stat.size.zero?
      id = "#{stat.dev}:#{stat.ino}"
      offsets = Store.db[:http_offsets]
      last = offsets[file_id: id]
      signature = Digest::SHA256.hexdigest(file.read(64))
      last = nil if last && (last[:position] > stat.size || last[:signature] != signature)
      return last[:opened] if last && last[:position] == stat.size

      opened = last ? last[:opened] : [stat.mtime.to_i, now].min
      file.seek(last ? last[:position] : 0)
      while file.pos < stat.size
        groups = {}
        start = file.pos
        position = start
        while file.pos < stat.size && file.pos - start < 2_097_152
          line = file.gets(8192)
          break unless line
          if !line.end_with?("\n")
            break if line.bytesize < 8192
            # Skip unexpectedly long lines in bounded chunks.
            until line.end_with?("\n") || file.pos >= stat.size
              line = file.gets(8192)
              break unless line
            end
            position = file.pos
            next
          end
          position = file.pos
          row = project(line)
          next unless row && row['status'] && row['at'].between?(cutoff, now + 60)
          key = [row['at'] / 3600 * 3600, row['scope']]
          summary = groups[key] ||= bucket(*key)
          summary[:requests] += 1
          summary[:bytes] += row['bytes']
          summary[:client_errors] += 1 if row['status'].between?(400, 499)
          summary[:server_errors] += 1 if row['status'] >= 500
        end
        break if position == start
        Store.db.transaction(mode: :immediate) do
          groups.each_value do |totals|
            update = STATS.to_h { |key| [key, Sequel[key] + totals[key]] }
            Store.db[:http_hours].insert_conflict(target: %i[at scope], update: update).insert(totals)
          end
          fields = { opened: opened, position: position, signature: signature }
          offsets.insert_conflict(target: :file_id, update: fields).insert(fields.merge(file_id: id))
        end
        file.seek(position)
      end
      opened
    end
  rescue Errno::ENOENT, Errno::ELOOP
    nil
  end

  def rotate(pid, now)
    return unless pid.is_a?(Integer) && pid > 1
    target = File.join(directory, "access-#{Time.at(now).utc.strftime('%Y%m%dT%H%M%S')}-#{SecureRandom.hex(6)}.log")
    File.rename(active, target)
    begin
      Process.kill('USR1', pid)
    rescue SystemCallError
      File.rename(target, active) unless File.exist?(active)
      raise
    end
  end

  # A final flush at shutdown may overlap the regular maintenance worker.
  def tick(pid = nil, now: Time.now.to_i)
    @worker.synchronize { maintain(pid, now) }
  end

  def maintain(pid, now)
    cutoff = now - 86_400 * Integer(Store.settings.fetch('retention', 30)).clamp(1, 365)
    flush_errors
    Store.db[:nginx_errors].where { at < cutoff }.delete
    Store.db[:http_hours].where { at < cutoff }.delete
    archives.reverse_each do |path|
      if File.mtime(path).to_i < cutoff
        stat = File.lstat(path)
        next unless stat.file?
        File.unlink(path)
        Store.db[:http_offsets].where(file_id: "#{stat.dev}:#{stat.ino}").delete
      else
        aggregate(path, now, cutoff)
      end
    end
    opened = aggregate(active, now, cutoff)
    rotate(pid, now) if opened && (opened / 86_400 < now / 86_400 || File.size(active) >= ROTATE_SIZE)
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
