# frozen_string_literal: true

require_relative 'runtime_directory'
require_relative 'store'
require_relative 'access_archive'

module RamEvents
  extend self
  CAPACITY = 2048
  OFF = /(?:\A|(?<=[;{}]))[ \t\r\n]*access_log\s+off\s*;/i

  def normalize(row)
    [row, *Array(row['locations'])].each do |section|
      next unless section.is_a?(Hash)
      key = section.key?('advanced_http') ? 'advanced_http' : 'advanced'
      next unless section[key].is_a?(String)
      section[key] = section[key].lines.map do |line|
        content, comment = line.split(/(?=#)/, 2)
        next line unless content
        content.gsub(OFF) { row['access_log'] = false; '' } + comment.to_s
      end.join
    end
    row
  end

  def directives(text)
    clean = normalize('advanced'=>text)['advanced'].to_s
    active = RuntimeDirectory.without_comments(clean)
    if RuntimeDirectory::TEMP_DIRECTIVE.match?(active)
      raise ArgumentError, 'Angie temporary paths are managed by the gateway and must stay on tmpfs'
    end
    if active.match?(/(?:\A|[;{}\n])\s*acme(?:_[a-z0-9_]+)?\s/i)
      raise ArgumentError, 'Certificate automation is managed by Ruby; Angie may only read certificates.'
    end
    if active.match?(/\baccess_log\b/i)
      raise ArgumentError, 'Access logging is managed by the gateway for monitoring. Remove the access_log directive.'
    end
    clean
  end

  def start
    @root = RuntimeDirectory.events
    %w[settings hosts].each do |kind|
      Store.all(kind).each do |row|
        before = JSON.generate(row)
        row.delete('persist_access_log') if kind == 'settings'
        normalize(row)
        Store.save(kind,row) if before != JSON.generate(row)
      end
    end
  end

  def reset
    @last_misdirected = nil
    @ring = Array.new(CAPACITY)
    @guard = Mutex.new
    @history = Mutex.new
    @index = 0
    @hourly = {}
    @buckets = 0
    @opened = Time.now.to_i
    @logging = true
  end

  attr_reader :root
  def active? = !!@root
  # A legacy opt-out still suppresses peer details until explicitly enabled.
  def details?(row) = row['access_log'] != false || row['persist_access_log'] == true
  def global? = Store.monitoring? && @logging != false
  def logging=(value)
    @logging = value
  end

  def push(row)
    return unless @ring && global?
    AccessArchive.append(row) if AccessArchive.enabled? || row['url']
    @guard.synchronize do
      @ring[@index] = row
      @index = (@index + 1) % CAPACITY
    end
  end

  def clear_recent
    @guard.synchronize { @ring.fill(nil) }
  end

  def recent
    rows = @guard.synchronize { @ring.rotate(@index) }
    rows.compact!
    rows.reverse!
  end

  # Intern the few valid pairs once. Never expose a raw log value as a label
  # or infer a block from an ordinary backend 403.
  BLOCK_KEYS = [403, 444].to_h do |status|
    [status, RequestBlock::REASONS.to_h { |reason| [reason, [status, reason].freeze] }.freeze]
  end.freeze

  def block_key(scope, status, source, reason)
    if RequestBlock::DEFAULT.include?(reason)
      return unless scope == 'default' && %w[angie nginx].include?(source)
      return if reason == 'invalid_request' && status != 444
    else
      return unless source == 'access-denied'
    end
    BLOCK_KEYS[status]&.[](reason)
  end

  def record(row, at)
    scope = row['scope']
    return unless Logbook::SCOPE.match?(scope.to_s)
    ip = row['ip']
    ip = nil unless ip.is_a?(String) && ip.match?(/\A[0-9a-fA-F.:]{2,45}\z/)
    blocked = block_key(scope, row['status'], row['source'], row['block']) if row['block']
    http(scope, at, row['status'], row['bytes'], ip, row['method'], row['url'], row.fetch('received', 0), row['source'], row['scheme'], blocked)
  end

  # Call only with validated scalar fields. Angie also emits anonymous
  # counter-only rows when access details have been disabled.
  def http(scope, at, status, bytes, ip, method, url = nil, received = 0, source = nil, scheme = nil, blocked = nil)
    return unless Store.monitoring?
    if scope == 'admin' && status == 421 && (!@last_misdirected || at >= @last_misdirected + 60)
      @last_misdirected = at
      warn 'Angie: management HTTP 421. Use the configured management hostname or check ruby bin/ysnp status offline.'
    end
    if ip && global?
      # Do not keep an entire access-log chunk alive for a long IPv6 value.
      ip = +''.b << ip if ip.bytesize > 20
      # Share recurring validated labels across the RAM ring and writer queue.
      # Never intern an IP address, URL or unrecognised method.
      event = {'at'=>at, 'scope'=>-scope, 'status'=>status, 'bytes'=>bytes,
               'ip'=>ip, 'method'=>Logbook::METHODS.include?(method) ? -method : 'OTHER'}
      # Keep the incoming protocol even when URL storage is disabled.
      event['scheme'] = -scheme if AccessArchive::SCHEME_PREFIX.key?(scheme)
      if source && (AccessArchive::ACME_SOURCES.include?(source) || (status >= 400 && AccessArchive::ERROR_SOURCES.include?(source)))
        event['source'] = -source
      end
      event['block'] = blocked.last if blocked
      if source == 'angie' && scope.start_with?('hosts:')
        event['reason'] = 'upstream_gateway_error' if status == 502
        event['reason'] = 'upstream_timeout' if status == 504
      elsif status == 200 && bytes == 0 && method == 'GET' && scheme&.include?('-http')
        event['reason'] = 'upstream_empty_response'
      end
      event['url'] = url if url && !url.eql?('')
      push(event)
    end
    return if scope == 'admin' || scope == 'default'
    hour = at / 3600 * 3600
    @history.synchronize do
      group = @hourly[hour]
      totals = group && group[scope]
      unless totals
        next if @buckets >= 8192
        group ||= @hourly[hour] = {}
        totals = group[scope] = Logbook.bucket(hour,scope)
        @buckets += 1
      end
      totals[:requests] += 1
      totals[:received] += received
      totals[:bytes] += bytes
      totals[:client_errors] += 1 if status.between?(400,499)
      totals[:server_errors] += 1 if status >= 500
    end
  end

  def flush
    @history.synchronize do
      return if @hourly.empty?
      Store.db.transaction(mode: :immediate) do
        update = Logbook::STATS.to_h { |key| [key, Sequel[key] + Sequel[:excluded][key]] }
        hours = Store.db[:http_hours].insert_conflict(target: %i[at scope], update: update)
        @hourly.each_value do |group|
          group.each_value.each_slice(128) { |rows| hours.multi_insert(rows) }
        end
      end
      @hourly.clear
      @buckets = 0
    end
  end

  # Only discard the managed raw files after the disabled configuration
  # is active and both the reader and rotation thread have stopped.
  def discard_logs
    return unless @root && !Store.monitoring?
    %w[access.log access.log.old].each do |filename|
      File.unlink(File.join(@root, filename))
    rescue Errno::ENOENT
      next
    rescue SystemCallError => e
      warn "Unable to remove temporary Angie log (#{e.class})"
    end
  end

  # Readers keep their descriptor until the old worker has finished writing.
  def rotate(pid, now)
    path = Logbook.active
    n = File.size?(path)
    return unless n && (n >= 2_097_152 || now - @opened >= 60)
    old = path + '.old'
    File.rename(path, old)
    begin
      Process.kill('USR1', pid)
      File.unlink(old)
      @opened = now
    rescue SystemCallError
      File.rename(old,path) unless File.exist?(path)
      raise
    end
  end
end
