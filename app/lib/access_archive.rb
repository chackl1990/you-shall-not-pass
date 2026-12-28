# frozen_string_literal: true

require_relative 'store'
require_relative 'access_url'
require_relative 'request_block'

require 'time'
require 'zlib'
require 'tmpdir'
require 'digest/sha2'

# One private, append-only text file per service and UTC day. The network and monitoring
# threads only queue normalized events. They never wait for the filesystem.
module AccessArchive
  extend self
  LIMIT = 65_536
  BATCH = 4096
  MAX_READ = 4 * 1024 * 1024
  FILE_NAME = /\A\d{4}-\d\d-\d\d(?:-(hosts|streams)-([1-9]\d{0,18}))?(?:-legacy-[a-f0-9]{64})?(?:-part-\d+)?\.log(?:\.gz)?\z/
  # Older files put the country after the IP, or have no country at all.
  STAMP = /\A(?<stamp>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)/
  CLIENT_PROTOCOLS = %w[http https http1.1 https1.1 http2 http3].freeze
  PROTOCOL_PATTERN = /http(?:s?1\.1|[s23])?(?:-http(?:1\.1|[23]))?/
  SCHEME_PREFIX = CLIENT_PROTOCOLS.flat_map do |client|
    [client, "#{client}-http1.1", "#{client}-http2", "#{client}-http3"]
  end.to_h { |name| [name, " #{name}".freeze] }.freeze
  SERVICE_PREFIX = /#{STAMP}(?: (?<scheme>#{PROTOCOL_PATTERN}))? (?<label>[a-zA-Z0-9][a-zA-Z0-9._-]{0,119})/
  IP = /(?<ip>[a-fA-F0-9.:]{2,45})/
  EVENT_FIELDS = /(?<method>[A-Z]{2,12}) (?<status>\d{1,3}) (?<bytes>\d{1,20})/
  ACME_SOURCES = %w[acme-ruby acme-passthrough acme-missing].freeze
  ERROR_SOURCES = %w[upstream access-denied angie nginx].freeze
  SOURCE_PATTERN = Regexp.union(ERROR_SOURCES + ACME_SOURCES)
  LOG_REASONS = (RequestBlock::REASONS + %w[upstream_gateway_error upstream_timeout upstream_empty_response]).freeze
  SOURCE = /(?: (?<source>#{SOURCE_PATTERN}))?(?: reason=(?<block>#{Regexp.union(LOG_REASONS)}))?/
  REQUEST_HOST = /\A#{AccessURL::REQUEST_HOST}\z/
  ENDING = /(?: (?<url>#{AccessURL::URL}))?(?: host=(?:[a-z0-9.-]{1,253}|\/))?\n\z/
  LINE = /#{SERVICE_PREFIX} (?<country>[A-Z]{2}) #{IP} #{EVENT_FIELDS}#{SOURCE}#{ENDING}/
  IP_FIRST_LINE = /#{SERVICE_PREFIX} #{IP} (?:(?:[🇦-🇿]{2}|🌐) )?(?<country>[A-Z]{2}) #{EVENT_FIELDS}#{SOURCE}#{ENDING}/
  LEGACY_LINE = /#{STAMP} (?<label>(?:hosts|streams):[1-9]\d{0,18}) #{IP} #{EVENT_FIELDS}#{ENDING}/

  # Parse once per request. Each alternative must match in full on one line.
  class Search
    MAX_LENGTH = 256
    MAX_TERMS = 16
    attr_reader :candidate

    def initialize(query)
      raise ArgumentError, "Search accepts up to #{MAX_LENGTH} characters." if query.length > MAX_LENGTH
      @groups = query.downcase.split('|').map(&:split).reject(&:empty?)
      raise ArgumentError, "Search accepts up to #{MAX_TERMS} terms." if @groups.sum(&:size) > MAX_TERMS
      @groups.each { |group| group.map! { |word| parse(word) } }
      # A negative-only alternative can match any line. Otherwise use
      # one required positive term per alternative before parsing the row.
      candidates = @groups.map do |group|
        positive = group.reject(&:last)
        return if positive.empty?
        field, term = positive.find { |key, _| key == :status } || positive.first
        case field
        when :status then term.length == 1 ? / #{term}\d\d \d/ : / #{term} \d/
        when :source then " #{term}"
        when :reason then " reason=#{term}"
        when :country then " #{term} "
        when :protocol then / #{Regexp.escape(term)}(?: |-)/
        when :url then /#{Regexp.escape(term)}/i
        end
      end
      @candidate = Regexp.union(candidates)
    end

    def match?(row)
      country = status = url = nil
      @groups.any? do |group|
        group.all? do |field, term, exclude|
          found = case field
                  when :source
                    row.regexp != LEGACY_LINE && row[:source] == term
                  when :reason
                    row.regexp != LEGACY_LINE && row[:block] == term
                  when :protocol
                    row.regexp != LEGACY_LINE && (row[:scheme] == term || row[:scheme]&.start_with?("#{term}-"))
                  when :country
                    row.regexp != LEGACY_LINE && (country ||= row[:country]) == term
                  when :status
                    status ||= row[:status]
                    status.length == 3 && status.start_with?(term)
                  when :line
                    term.match?(row.string)
                  when :url
                    url ||= row[:url]&.downcase
                    url && !term.empty? && url.include?(term)
                  end
          exclude ? !found : found
        end
      end
    end

    private

    def parse(word)
      exclude = word.start_with?('-')
      term = word.delete_prefix('-')
      raise ArgumentError, 'Enter a term after the minus sign.' if term.empty?
      reason = term.delete_prefix('reason=')
      return [:reason, reason, exclude] if LOG_REASONS.include?(reason)
      case term
      when *ACME_SOURCES then [:source, term, exclude]
      when *SCHEME_PREFIX.keys then [:protocol, term, exclude]
      when /\A[a-z]{2}\z/ then [:country, term.upcase, exclude]
      when /\A\d{3}\z/ then [:status, term, exclude]
      when /\A\d(?:xx|\*\*)\z/ then [:status, term[0], exclude]
      else
        if exclude && !term.start_with?('url:')
          [:line, /#{Regexp.escape(term)}/i, true]
        else
          [:url, term.delete_prefix('url:'), exclude]
        end
      end
    end
  end

  def url_policy(scope) = @url_policies[scope]
  def safe_url(value, scope = 'default') = url_policy(scope)&.filter(value)

  def setup
    @root = LogFiles.root
    @names = {}
    old = File.join(Store.data, 'access-logs')
    if File.directory?(old) && !File.symlink?(old) && LogFiles.directory(old)
      directory(create: true)
      target = File.join(@root, 'legacy')
      File.rename(old, target) unless File.exist?(target)
    end
    @cutoff = Time.now.to_i - 86_400 * Integer(Store.settings.fetch('retention', 30)).clamp(1, 365)
    @pruned = @rotated = nil
    migrate if Store.db.table_exists?(:access_events)
    @guard = Mutex.new
    @page_lock = Mutex.new
    @pages = {}
    @pending = []
    @dropped = 0
    @since = {}.freeze
    @wakeup = SizedQueue.new(1)
  end

  def configure(scopes, startup: false, now: Time.now.to_i)
    marker = Regexp.new(AccessURL.markers(Store.settings), Regexp::IGNORECASE)
    policies = {'default'=>AccessURL.new({}, marker)}
    # Event timestamps have second precision. Never backfill the RAM ring
    # or unparsed input from before the administrator enabled persistence.
    @names = %w[hosts streams].each_with_object({}) do |kind, names|
      Store.all(kind).each do |item|
        name = LogFiles.service_name(kind, item)
        scope = "#{kind}:#{item['id']}"
        policies[scope] = AccessURL.new(item, marker)
        names[scope] = [name, name.partition('-#').first].freeze
      end
    end.freeze
    @url_policies = policies.freeze
    previous = @since
    @since = scopes.to_h { |scope| [scope, previous.fetch(scope, startup ? 0 : now + 1)] }.freeze
  end

  def enabled? = @since && !@since.empty?

  def saving?(scope) = @since&.key?(scope)

  def append(row)
    since = @since[row['scope']]
    # Also protect the RAM ring from stale workers and older JSON formats.
    # Do this before sharing the event with either reader or writer.
    if row['scope'] == 'default'
      name = row.delete('url')
      if since && row['at'] >= since
        row['requested_host'] = name.is_a?(String) && REQUEST_HOST.match?(name) ? name : '/'
      end
    elsif row['url']
      url = safe_url(row['url'], row['scope']) if since
      row['url'] = url
      row.delete('url') unless url
    end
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
    return if !@pending || @wakeup.closed?
    return if @pending.empty? && @rotated == Time.now.to_i.div(86_400)
    @wakeup.push(true, true)
  rescue ThreadError
    # A pending wakeup will also collect this batch.
    nil
  end

  def start
    @wakeup = SizedQueue.new(1) if @wakeup.closed?
    @writer = Thread.new do
      Thread.current.name = "access-archive"
      while @wakeup.pop
        flush
        rotate
      end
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

  def directory(create: false) = LogFiles.directory(@root, create: create)
  def open_log(path, write: false, &block) = LogFiles.open_log(path, write: write, &block)

  def write_batch(root, rows)
    buffers = {}
    names = @names # Keep the folder and label consistent across a concurrent rename.
    legacy = root != @root
    pattern = legacy ? LEGACY_LINE : LINE
    last = stamp = day = nil
    rows.each do |row|
      at = row.fetch('at')
      if last != at
        last = at
        stamp = Time.at(at).utc.iso8601
        day = stamp[0,10]
      end
      scope = row['scope']
      ip = row['ip']
      if !legacy && scope == 'tls_rejected'
        next unless /\A[0-9a-fA-F.:]{2,45}\z/.match?(ip)
        services = buffers[day] ||= {}
        name = row['sni']
        name = '/' unless name.is_a?(String) && REQUEST_HOST.match?(name)
        (services[scope] ||= +''.b) << "#{stamp} TLS rejected #{Logbook.countries.access_code(ip)} #{ip}  No matching HTTPS host (SNI missing or unrecognized) sni=#{name}\n"
        next
      end
      if legacy
        label = scope
        country = nil
      else
        label = scope == 'default' ? 'unassigned-http' : names[scope]&.last || scope.partition(':').first
        country = Logbook.countries.access_code(ip)
      end
      source = row['source'] unless legacy
      reason = (row['block'] || row['reason']) unless legacy
      protocol = SCHEME_PREFIX[row['scheme']] unless legacy
      line = "#{stamp}#{protocol} #{label}#{" #{country}" if country} #{ip} #{row['method']} #{row['status']} #{row['bytes']}#{" #{source}" if source}#{" reason=#{reason}" if reason}#{" #{row['url']}" if row['url']}#{" host=#{row['requested_host']}" if row['requested_host']}\n"
      raise ArgumentError unless pattern.match?(line)
      services = buffers[day] ||= {}
      (services[scope] ||= +''.b) << line
    end
    buffers.each do |day, services|
      services.each do |scope, buffer|
        if root == @root && LogFiles::NETWORK_LOGS.key?(scope)
          LogFiles.append_lines(scope, buffer, day)
          next
        end
        path = if root == @root
                 name = names[scope]&.first || scope.sub(':', '-#')
                 LogFiles.access_path(scope, name, day)
               else
                 File.join(root, "#{day}-#{scope.tr(':', '-')}.log")
               end
        open_log(path, write: true) { |file| file.write(buffer) }
      end
    end
  end

  # A retry after interruption produces the same names without appending
  # duplicates. Keep the old table until every exported file is durable.
  def migrate
    events = Store.db[:access_events]
    unless events.empty?
      directory(create: true)
      legacy = File.join(@root, 'legacy')
      LogFiles.directory(legacy, create: true)
      Dir.mktmpdir('.export-', @root) do |work|
        events.order(:id).each_slice(BATCH) do |rows|
          write_batch(work, rows.map { |row| row.transform_keys(&:to_s) })
        end
        Dir.each_child(work) do |name|
          file = File.join(work, name)
          open_log(file, write: true, &:fsync)
          digest = Digest::SHA256.file(file).hexdigest
          File.rename(file, File.join(legacy, "#{name.delete_suffix('.log')}-legacy-#{digest}.log"))
        end
        File.open(legacy, &:fsync)
      end
    end
    Store.db.drop_table(:access_events)
  rescue SystemCallError, IOError, Sequel::Error, ArgumentError, RangeError => e
    Logbook.management "Access log export failed (#{e.class}). Previous database rows retained for retry at startup."
  end
  private :directory, :open_log, :write_batch, :migrate

  # Only the single archive writer rotates files. Never compress in a request
  # or in the sampler. Late events get their own part on the next pass.
  def rotate(now: Time.now.to_i)
    day = now.div(86_400)
    return if @rotated == day
    @rotated = day
    LogFiles.maintain(Time.at(now).utc.strftime('%F'), Time.at(@cutoff).utc.strftime('%F'))
  rescue SystemCallError, IOError => e
    warn "Log rotation failed (#{e.class})"
  end

  def prune(cutoff)
    @cutoff = cutoff
    day = cutoff.div(86_400)
    return if day == @pruned
    LogFiles.maintain(nil, Time.at(cutoff).utc.strftime('%F'))
    @pruned = day
  rescue SystemCallError, IOError => e
    warn "Log retention failed (#{e.class})"
  end

  # Read complete lines backwards, with bounded memory even on a busy server.
  # An incomplete tail is ignored until the next refresh.
  def reverse_lines(file, budget, ending: file.size, chunks: nil, ip: '')
    offset = cursor = ending
    suffix = +''.b
    while offset.positive? && budget.positive?
      # Gzip is sequential. Read its bounded window in reverse block order
      # without joining it into another multi-megabyte string.
      if chunks
        block = chunks.pop
        break unless block
        size = [budget, block.bytesize].min
        block = block.byteslice(-size, size) if size < block.bytesize
      else
        size = [offset, budget, 64 * 1024].min
        block = file.pread(size, offset - size)
        break unless block.bytesize == size
      end
      offset -= size
      budget -= size
      block << suffix
      if !ip.empty? && ip.ascii_only? && !block.include?(ip)
        # Keep the first fragment; the IP itself can straddle two blocks.
        prefix = block.index("\n")
        suffix = offset.zero? ? +''.b : (prefix ? block.byteslice(0, prefix + 1) : block)
        cursor = offset + suffix.bytesize
      else
        lines = block.lines
        suffix = offset.zero? ? +''.b : lines.shift
        lines.reverse_each do |line|
          cursor -= line.bytesize
          return [budget, cursor] if yield(line, cursor) == :stop
        end
      end
      if suffix.bytesize > 10_000
        cursor -= suffix.bytesize
        suffix = +''.b
      end
    end
    [budget, cursor]
  end
  private :reverse_lines

  def candidates(user, scopes, scope, history:)
    return [] unless directory
    allowed = scopes.to_h { |key| [key, true] } unless user['admin']
    return [] if allowed && !scope.empty? && !allowed.key?(scope)
    oldest = Time.at(@cutoff).utc.strftime('%F')
    today = Time.now.utc.strftime('%F')
    return [] if allowed&.empty?
    LogFiles.service_files.filter_map do |date, service, path|
      next unless date >= oldest && (date < today) == history
      next if service && ((!scope.empty? && service != scope) || (allowed && !allowed.key?(service)))
      ["#{date}-#{service.to_s.tr(':', '-')}-#{File.basename(path)}", service, allowed, path]
    end.sort_by(&:first).reverse!
  end

  def reader(scope, ip, service, allowed, raw, path, filter)
    folder = File.basename(File.dirname(path))
    label = folder.partition('-#').first if service && LogFiles::SERVICE.match?(folder)
    candidate = filter&.candidate
    last_stamp = at = nil
    lambda do |line|
      next unless ip.empty? || line.include?(ip)
      line.force_encoding(Encoding::UTF_8)
      next unless line.valid_encoding?
      next if candidate && !candidate.match?(line)
      if label && (match = LINE.match(line) || IP_FIRST_LINE.match(line))
        next unless match[:label] == label
        key = service
      else
        match = LEGACY_LINE.match(line)
        next unless match
        key = match[:label]
        next if service && key != service
      end
      next unless scope.empty? || key == scope
      next if allowed && !allowed.key?(key)
      next unless ip.empty? || match[:ip].include?(ip)
      next if filter && !filter.match?(match)
      # The validated timestamp is the fixed-width prefix on every layout.
      # Do not materialize the identical capture on each row in a burst.
      unless last_stamp && line.start_with?(last_stamp)
        begin
          stamp = match[:stamp]
          at = Time.iso8601(stamp).to_i
          last_stamp = stamp
        rescue ArgumentError
          next
        end
      end
      next if at < @cutoff
      next [at, line] if raw
      {'at'=>at, 'scope'=>key, 'ip'=>match[:ip], 'method'=>match[:method],
       'scheme'=>(match[:scheme] unless match.regexp == LEGACY_LINE),
       'source'=>(match[:source] unless match.regexp == LEGACY_LINE),
       'block'=>(match[:block] unless match.regexp == LEGACY_LINE),
       'status'=>match[:status].to_i, 'bytes'=>match[:bytes].to_i, 'url'=>match[:url]}.compact
    end
  end
  private :reader, :candidates

  def recent(user, scopes, scope:, ip:, raw: false, search: '')
    filter = Search.new(search) unless search.empty?
    rows = []
    budget = MAX_READ
    candidates(user, scopes, scope, history: false).each do |_, service, allowed, path|
      break if budget.zero?
      parse = reader(scope, ip, service, allowed, raw, path, filter)
      before = rows.size
      open_log(path) do |file|
        budget, = reverse_lines(file, budget, ip: ip) do |line|
          row = parse.call(line)
          next unless row
          rows << row
          next unless rows.size - before == 500
          return rows if !scope.empty? && before.zero?
          :stop
        end
      end
      if before.positive? && rows.size > before && scope.empty?
        rows = rows.each_with_index.sort_by { |row, i| [-(raw ? row.first : row['at']), i] }.first(500).map!(&:first)
      end
    rescue Errno::ENOENT
      next
    end
    rows.first(500)
  end

  # Only explicit history requests open gzip. Keep the last window in
  # memory; an uncompressed file supports reading backwards directly.
  def gzip_window(file, ending)
    chunks = []
    total = 0
    Zlib::GzipReader.wrap(file) do |gzip|
      while !ending || total < ending
        size = ending ? [ending - total, 65_536].min : 65_536
        chunk = gzip.read(size)
        break if !chunk || chunk.empty?
        chunks << chunk
        chunks.shift if chunks.size > MAX_READ / 65_536 + 1
        total += chunk.bytesize
      end
    end
    [chunks, total]
  end
  private :gzip_window

  def file_reader(kind, user, scope, search: '')
    raise Management::Forbidden unless user['admin'] || kind == 'audit'
    permitted = Access.scope_labels(user) unless user['admin']
    filter = Search.new(search) if kind == 'default' && !search.empty?
    candidate = filter&.candidate
    lambda do |line|
      next unless line.end_with?("\n") && line.bytesize <= 10_000
      line.force_encoding(Encoding::UTF_8)
      next unless line.valid_encoding?
      if filter
        next if candidate && !candidate.match?(line)
        row = LINE.match(line) || IP_FIRST_LINE.match(line)
        next unless row && row[:label] == 'unassigned-http' && filter.match?(row)
      end
      if kind == 'audit'
        stamp, label, actor, action = line.chomp.split('  ', 4)
        service = LogFiles.service_scope(label)
        next unless scope.empty? || service == scope
        if permitted
          next unless permitted.key?(service)
          actor = actor == user['username'] ? 'You' : 'Another operator'
          action = 'Configuration change' unless %w[Created Updated Deleted].include?(action)
          line = "#{stamp}  #{label}  #{actor}  #{action}\n"
        end
      end
      [0, line]
    end
  end

  def current(kind, user, scope: '', search: '')
    parse = file_reader(kind, user, scope, search: search)
    path = LogFiles.active(kind)
    return [] unless LogFiles.directory(LogFiles.root) && LogFiles.directory(File.dirname(path))
    rows = []
    open_log(path) do |file|
      reverse_lines(file, MAX_READ) do |line|
        row = parse.call(line)
        rows << row if row
        :stop if rows.length == 500
      end
    end
    rows.reverse!
  rescue Errno::ENOENT
    []
  end

  # Positions contain only relative file identifiers and byte offsets. Recheck
  # access and filters on every request. Never retain log contents in the cache.
  def live_page(user, scopes, scope:, ip:, kind:, search: '', cursor: nil)
    access = %w[access saved_access].include?(kind)
    filter = Search.new(search) if access && !search.empty?
    parse_file = file_reader(kind, user, scope, search: search) unless access
    context = [user['id'], user['admin'], access ? 'access' : kind, scope, ip, search]
    today = day = Time.now.utc.strftime('%F')
    if cursor
      saved = @page_lock.synchronize { @pages[cursor] }
      raise ArgumentError, 'Log position expired. Return to latest.' unless saved && saved.first == context
      _, day, previous = saved
    end
    files = if access
              candidates(user, scopes, scope, history: day < today).select { |key,| key.start_with?(day) }
            else
              active = LogFiles.active(kind)
              if day < today && cursor
                rotated = LogFiles.archives(kind).select { |date,| date == day }.max_by(&:last)
                [[kind,nil,nil,rotated ? rotated.last : active]]
              elsif LogFiles.directory(LogFiles.root) && LogFiles.directory(File.dirname(active))
                [[kind,nil,nil,active]]
              else
                []
              end
            end
    budget = MAX_READ
    positions = {}
    consumed = {}
    rows = []
    files.each do |key, service, allowed, path|
      key = key.delete_suffix('.gz')
      next if previous && !previous.key?(key)
      ending = previous && previous[key]
      parse = parse_file || reader(scope, ip, service, allowed, true, path, filter)
      start = rows.size
      open_log(path) do |file|
        if budget.zero?
          positions[key] = ending || file.size
          next
        end
        if path.end_with?('.gz')
          chunks, initial = gzip_window(file, ending)
        else
          initial = [ending || file.size, file.size].min
          chunks = nil
          day = file.mtime.utc.strftime('%F') unless access || cursor
        end
        positions[key] = initial
        budget, pos = reverse_lines(file, budget, ending: initial, chunks: chunks, ip: access ? ip : '') do |line, offset|
          row = parse.call(line)
          next unless row
          rows << [row, key, offset]
          :stop if rows.length - start == 500
        end
        consumed[key] = [rows.length - start, pos]
      end
      if start.positive? && rows.size > start
        rows = rows.each_with_index.sort_by { |(row,_,_),index| [-row.first,index] }.first(500).map!(&:first)
      end
    rescue Errno::ENOENT
      raise ArgumentError, 'Log rotated. Retry or return to latest.' if cursor
      next
    end
    rows.each do |_,key,offset|
      positions[key] = offset
      consumed[key][0] -= 1
    end
    consumed.each { |key,(count,pos)| positions[key] = pos if count.zero? }
    positions.delete_if { |_,v| v == 0 }
    more = "archives:#{day}"
    unless positions.empty?
      more = "live-#{SecureRandom.hex(16)}"
      @page_lock.synchronize do
        @pages.shift while @pages.size >= 256
        @pages[more] = [context, day, positions]
      end
    end
    {lines: rows.reverse!.map!(&:first), cursor: more, day: day}
  end

  def history(user, scopes, scope:, ip:, cursor:, kind: 'access', search: '')
    access = %w[access saved_access].include?(kind)
    if cursor.to_s.start_with?('live-')
      page = live_page(user, scopes, scope: scope, ip: ip, kind: kind, search: search, cursor: cursor)
      page[:lines].map!(&:last)
      return page
    end
    cutoff_day = cursor.to_s[/\Aarchives:(\d{4}-\d{2}-\d{2})\z/, 1]
    if access
      filter = Search.new(search) unless search.empty?
      files = candidates(user, scopes, scope, history: true)
    else
      parse = file_reader(kind, user, scope, search: search)
      oldest = Time.at(@cutoff).utc.strftime('%F')
      files = LogFiles.archives(kind).filter_map do |date, _, path|
        ["#{date}-#{File.basename(path)}", nil, nil, path] if date >= oldest
      end.sort_by(&:first).reverse!
    end
    # A cursor is only a position in the newly authorized listing, never a path.
    if cutoff_day
      files.reject! { |name,| name[0,10] >= cutoff_day }
      cursor = ''
    end
    key, offset = cursor.to_s.split(':', 2)
    if key && !key.empty?
      # A plain file can have been compressed since the previous click.
      key = "#{key}.gz" if key.end_with?('.log') && files.none? { |name,| name == key }
      files = files.drop_while { |name,| name > key }
    end
    return {lines: [], cursor: nil} if files.empty?
    name, service, allowed, path = files.shift
    ending = offset.to_i if key == name && offset && offset.match?(/\A[1-9]\d{0,17}\z/)
    parse ||= reader(scope, ip, service, allowed, true, path, filter)
    rows = []
    pos = initial = nil
    open_log(path) do |file|
      if name.end_with?('.gz')
        chunks, initial = gzip_window(file, ending)
      else
        initial = [ending || file.size, file.size].min
      end
      _, pos = reverse_lines(file, MAX_READ, ending: initial, chunks: chunks, ip: access ? ip : '') do |line|
        row = parse.call(line)
        rows << row.last if row
        :stop if rows.size == 500
      end
    end
    more = pos.positive? && pos < initial ? "#{name}:#{pos}" : files.first&.first
    {lines: rows.reverse!, cursor: more, day: name[0,10]}
  end
end
