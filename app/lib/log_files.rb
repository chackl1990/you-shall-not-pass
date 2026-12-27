# frozen_string_literal: true

require 'time'
require 'tempfile'
require 'zlib'

# Only trusted event producers write here. Never copy process stdout,
# renderer frames, request headers or NGINX stderr into a persistent log.
module LogFiles
  extend self
  NETWORK_LOGS = {
    'default'=>['persist_unassigned_http', 'Unassigned HTTP'],
    'tls_rejected'=>['persist_tls_rejected', 'TLS rejected']
  }.freeze
  SOURCES = {
    'default'=>'nginx/unassigned-http', 'tls_rejected'=>'nginx/tls-rejected',
    'errors'=>'nginx/error', 'acme'=>'acme/acme', 'audit'=>'changes/changes',
    'ruby_management'=>'ruby-management/ruby-management',
    'ruby_public'=>'ruby-public/ruby-public', 'ruby_relay'=>'ruby-relay/ruby-relay'
  }.freeze
  LOCK = Mutex.new
  DAY = /\d{4}-\d\d-\d\d/
  SERVICE = /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,119}-#([1-9]\d{0,18})\z/

  # Existing explicit choices win. Respect imported access_log off until
  # the operator chooses to persist that service's events.
  def persist?(row, key = 'persist_access_log')
    if key == 'persist_access_log'
      return false if row['type'] == 'management'
      return row['access_log'] != false unless row.key?(key)
    end
    row.fetch(key, true) == true
  end

  def root = File.join(Store.data, 'logs')

  def directory(path, create: false)
    if create
      begin
        Dir.mkdir(path, 0o700) unless File.exist?(path)
      rescue Errno::EEXIST
        # Another writer created the directory. Validate it below.
      end
    end
    stat = File.lstat(path)
    raise IOError unless stat.directory? && stat.owned? && (stat.mode & 0o077).zero?
    true
  rescue Errno::ENOENT
    raise if create
    false
  end

  # Rebuild from individual basenames below the configured root. The final
  # file may not exist yet, so check each parent before allowing O_CREAT.
  def checked_log_path(path, write:)
    base = root
    leaf = File.basename(path)
    parent = File.dirname(path)
    folder = File.basename(parent)
    raise IOError unless /\A[a-zA-Z0-9][a-zA-Z0-9._#-]*\.log(?:\.gz)?\z/.match?(leaf)
    raise IOError if write && leaf.end_with?('.gz')

    if SERVICE.match?(folder)
      kind = File.basename(File.dirname(parent))
      raise IOError unless %w[hosts streams].include?(kind)
      raise IOError unless leaf.start_with?(folder) && /\A-#{DAY}(?:-part-\d+)?\.log(?:\.gz)?\z/.match?(leaf.delete_prefix(folder))
      parts = [kind, folder]
    elsif folder == 'legacy' || /\A\.export-[a-zA-Z0-9_-]+\z/.match?(folder)
      raise IOError unless AccessArchive::FILE_NAME.match?(leaf)
      parts = [folder]
    else
      stem = leaf.sub(/(?:-#{DAY}(?:-part-\d+)?)?\.log(?:\.gz)?\z/, '')
      raise IOError unless SOURCES.value?("#{folder}/#{stem}")
      parts = [folder]
    end

    safe = File.join(base, *parts, leaf)
    raise IOError unless safe == path && directory(base)
    parts.each do |part|
      base = File.join(base, part)
      raise IOError unless directory(base)
    end
    safe
  end
  private :checked_log_path

  def open_log(path, write: false)
    path = checked_log_path(path, write: write)
    mode = write ? File::WRONLY | File::CREAT | File::APPEND : File::RDONLY
    File.open(path, mode | File::NOFOLLOW | File::NONBLOCK, 0o600) do |file|
      stat = file.stat
      raise IOError unless stat.file? && stat.owned? && stat.nlink == 1 && (stat.mode & 0o077).zero?
      yield file.binmode
    end
  end

  def service_name(kind, item)
    domain = kind == 'hosts' ? Array(item['domains']).first : item['auth_domain']
    name = domain.to_s.split('/').first.to_s
    name = item['name'].to_s if name.empty?
    name = name.sub(/\A\*\./, 'wildcard.').gsub(/[^a-zA-Z0-9._-]+/, '-').sub(/\A[^a-zA-Z0-9]+/, '')[0,120]
    "#{name.empty? ? kind : name}-##{Integer(item['id'])}"
  end

  def access_path(scope, name, day)
    raise ArgumentError unless /\A#{DAY}\z/.match?(day)
    kind, id = scope.split(':')
    raise ArgumentError unless %w[hosts streams].include?(kind) && SERVICE.match(name)&.[](1) == id
    parent = File.join(root, kind)
    directory(parent, create: true)
    folder = File.join(parent, name)
    directory(folder, create: true)
    File.join(folder, "#{name}-#{day}.log")
  end

  def active(kind) = File.join(root, "#{SOURCES.fetch(kind)}.log")

  def seal(path, day)
    stat = File.lstat(path)
    raise IOError unless stat.file? && stat.owned? && stat.nlink == 1 && (stat.mode & 0o077).zero?
    stamp = stat.mtime.utc.strftime('%F')
    return if stamp >= day
    base = "#{path.delete_suffix('.log')}-#{stamp}"
    base += "-part-#{stat.mtime.to_i}" if File.exist?("#{base}.log") || File.exist?("#{base}.log.gz")
    raise IOError if File.exist?("#{base}.log") || File.exist?("#{base}.log.gz")
    File.rename(path, "#{base}.log")
  rescue Errno::ENOENT
    nil
  end

  def write(kind, message, at: Time.now.to_i)
    now = Time.now.utc
    day = now.strftime('%F')
    stamp = at == now.to_i ? now.iso8601 : Time.at(at).utc.iso8601
    text = message.to_s.encode('UTF-8', invalid: :replace, undef: :replace).gsub(/[[:cntrl:]]/, ' ')
    if kind == 'errors'
      # Leave room for the timestamp and newline in the 10,000-byte reader.
      text = text.byteslice(0, 9900).scrub('') + ' [truncated]' if text.bytesize > 9900
    else
      text = text[0, 2048]
    end
    append_lines(kind, "#{stamp}  #{text}\n", day)
  rescue SystemCallError, IOError, ArgumentError, RangeError => e
    warn "Unable to write #{kind} log (#{e.class})"
  end

  def append_lines(kind, lines, day)
    path = active(kind)
    LOCK.synchronize do
      directory(root, create: true)
      directory(File.dirname(path), create: true)
      seal(path, day)
      open_log(path, write: true) { |io| io.write(lines) }
    end
  end

  # Capture the name inside the transaction. IDs keep scope checks stable across renames.
  def change_label(scope)
    match = /\A(hosts|streams):([1-9]\d*)\z/.match(scope)
    return scope unless match
    kind, id = match.captures
    item = Store.get(kind, id)
    item ? service_label(kind, item) : scope
  end

  def service_label(kind, item)
    id = item.fetch('id')
    name = item['name'].to_s
    name = (kind == 'hosts' ? Array(item['domains']).first : item['auth_domain']).to_s if name.strip.empty?
    name = name.gsub(/[[:space:][:cntrl:]]+/, ' ').strip
    return "#{kind}:#{id}" if name.empty?
    "#{name} [#{kind == 'hosts' ? 'Host' : 'Stream'} #{id}]"
  end

  def service_scope(label)
    suffix = / \[(Host|Stream) ([1-9]\d*)\]\z/.match(label)
    suffix ? "#{suffix[1] == 'Host' ? 'hosts' : 'streams'}:#{suffix[2]}" : label
  end

  def change(row, label)
    actor = row['actor'].to_s
    action = row['action'].to_s
    if row['npm_audit_id']
      source = action[/ #(\d+)\z/, 1]
      user = actor[/\ANPM user #(\d+)\z/, 1]
      actor = "Source ID #{source}  User ID #{user}  #{actor.sub(/ #\d+\z/, '')}"
      action = action.sub(/ #\d+\z/, '')
    end
    write('audit', "#{label}  #{actor}  #{action}", at: row.fetch('at', Time.now.to_i))
  end

  # Yield only validated paths. A client never supplies a filesystem path.
  def service_files
    return enum_for(__method__) unless block_given?
    return unless directory(root)
    %w[hosts streams].each do |kind|
      parent = File.join(root, kind)
      next unless directory(parent)
      Dir.each_child(parent) do |name|
        match = SERVICE.match(name)
        next unless match
        folder = File.join(parent, name)
        next unless directory(folder)
        pattern = /\A#{Regexp.escape(name)}-(#{DAY})(?:-part-\d+)?\.log(?:\.gz)?\z/
        Dir.each_child(folder) do |file|
          date = pattern.match(file)
          yield date[1], "#{kind}:#{match[1]}", File.join(folder, file) if date
        end
      end
    end
    legacy = File.join(root, 'legacy')
    return unless directory(legacy)
    Dir.each_child(legacy) do |file|
      next unless (match = AccessArchive::FILE_NAME.match(file))
      yield file[0,10], (match[1] && "#{match[1]}:#{match[2]}"), File.join(legacy, file)
    end
  end

  def archives(kind)
    return enum_for(__method__, kind) unless block_given?
    path = active(kind)
    parent = File.dirname(path)
    return unless directory(root) && directory(parent)
    pattern = /\A#{Regexp.escape(File.basename(path, '.log'))}-(#{DAY})(?:-part-\d+)?\.log(?:\.gz)?\z/
    Dir.each_child(parent) do |file|
      date = pattern.match(file)
      yield date[1], nil, File.join(parent, file) if date
    end
  end

  def compress(path)
    target = "#{path}.gz"
    target = "#{path.delete_suffix('.log')}-part-#{Time.now.to_i}.log.gz" if File.exist?(target)
    return if File.exist?(target)
    open_log(path) do |file|
      Tempfile.create('.rotate-', File.dirname(path)) do |out|
        gzip = Zlib::GzipWriter.new(out, Zlib::BEST_SPEED)
        IO.copy_stream(file, gzip)
        gzip.finish
        out.fsync
        next unless File.identical?(path, file)
        File.rename(out.path, target)
        File.open(File.dirname(path), &:fsync)
        File.unlink(path)
      end
    end
  end

  def maintain(today, oldest)
    return unless directory(root)
    inputs = [service_files]
    SOURCES.each_key do |kind|
      path = active(kind)
      next unless directory(File.dirname(path))
      LOCK.synchronize { seal(path, today) } if today
      inputs << archives(kind)
    end
    inputs.each do |files|
      files.each do |day, _, path|
        if day < oldest
          File.unlink(path) if File.lstat(path).file?
        elsif today && day < today && path.end_with?('.log')
          compress(path)
        end
      rescue Errno::ENOENT
        next
      rescue IOError, SystemCallError, Zlib::Error => e
        warn "Log rotation failed (#{e.class})"
      end
    end
  end
end
