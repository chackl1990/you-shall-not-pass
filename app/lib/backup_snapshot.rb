# frozen_string_literal: true

require 'digest'
require 'tmpdir'
autoload :Zip, 'zip'
require_relative 'store'

# Shared snapshot format for stopped installations and the live worker.
# This code must never reopen the application's Store against the copy.
module BackupSnapshot
  extend self
  class Invalid < StandardError; end
  class Busy < StandardError; end

  SKIP = %w[.offline.lock .backups.lock .ysnp-restore backups run nginx nginx-run acme logs access-logs gate.sqlite-shm].freeze
  SQLITE_FILES = %w[gate.sqlite gate.sqlite-wal gate.sqlite-shm gate.sqlite-journal].freeze
  VOLATILE_TABLES = %w[identities form_keys leases api_tokens].freeze

  def lock(file)
    File.open(file, File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) do |f|
      raise Busy unless f.flock(File::LOCK_EX | File::LOCK_NB)
      yield
    end
  end

  def walk(root, rel = '', skip: [], &block)
    Dir.each_child(File.join(root, rel)) do |name|
      next if rel.empty? && skip.include?(name)
      path = rel.empty? ? name : File.join(rel, name)
      file = File.join(root, path)
      stat = File.lstat(file)
      case
      when stat.directory?
        block.call(path, :dir, nil)
        walk(root, path, &block)
      when stat.file? && stat.nlink == 1
        block.call(path, :file, file)
      when stat.symlink?
        label = path[%r{\Acertificates/(management|[0-9]+)\z}, 1]
        link = File.readlink(file)
        raise Invalid, 'Unsafe symbolic link' unless label && link.match?(%r{\A\.versions/#{label}/[0-9a-f]{32}\z})
        block.call(path, :link, link)
      else
        raise Invalid, 'Unexpected file type or hard link'
      end
    end
  end

  def copy(src, dest, skip: [])
    walk(src, skip: skip) do |path, type, value|
      target = File.join(dest, path)
      case type
      when :dir then Dir.mkdir(target, 0o700)
      when :link then File.symlink(value, target)
      when :file
        File.open(value, File::RDONLY | File::NOFOLLOW) do |input|
          File.open(target, 'wx', 0o600) { |out| IO.copy_stream(input, out) }
        end
      end
    end
  end

  def manifest(dir)
    entries = {}
    walk(dir) do |path, type, value|
      entries[path] = [type.to_s, type == :file ? Digest::SHA256.file(value).hexdigest : value]
    end
    { 'version' => 1, 'entries' => entries }
  end

  def verify_copy(location, files)
    expected = JSON.parse(File.read(File.join(location, 'manifest.json')))
    raise Invalid, 'Backup checksum mismatch' unless expected == manifest(files)
  end

  def verify(location)
    files = File.join(location, 'files')
    manifest_path = File.join(location, 'manifest.json')
    raise Invalid, 'Invalid snapshot' unless File.lstat(location).directory? &&
      File.lstat(files).directory? && File.lstat(manifest_path).file?
    verify_copy(location, files)
    files
  end

  # Verify the NRG1 sentinel using only staged bytes. The live key and all
  # live database connections remain untouched, including on failure.
  def check_key(db, key)
    row = db.get_first_value("SELECT payload FROM records WHERE kind = 'settings' AND id = 1")
    raise Invalid, 'Missing installation settings' unless row
    bytes = Base64.strict_decode64(JSON.parse(row).fetch('check'))
    cipher = OpenSSL::Cipher.new('aes-256-gcm').decrypt
    cipher.key = File.binread(key)
    cipher.iv = bytes.byteslice(0, 12)
    cipher.auth_tag = bytes.byteslice(12, 16)
    cipher.auth_data = 'NRG1'
    raise Invalid, 'Invalid key' unless cipher.update(bytes.byteslice(28..)) + cipher.final == 'gate'
  rescue KeyError, TypeError, ArgumentError, OpenSSL::Cipher::CipherError
    raise Invalid, 'Snapshot key verification failed'
  end

  def prepare(dir)
    db = File.join(dir, 'gate.sqlite')
    key = File.join(dir, 'master.key')
    raise Invalid, 'Missing database or key' unless File.file?(db) && File.size?(db) && File.file?(key) && File.size(key) == 32
    SQLite3::Database.open(db) do |copy|
      copy.execute('PRAGMA trusted_schema = OFF')
      check_key(copy, key)
      copy.execute('PRAGMA journal_mode = DELETE')
      VOLATILE_TABLES.each do |name|
        copy.execute("DELETE FROM #{name}") if copy.get_first_value("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?", [name])
      end
      copy.execute('VACUUM')
      raise Invalid, 'Database integrity failure' unless copy.get_first_value('PRAGMA integrity_check') == 'ok'
    end
    File.chmod(0o600, db)
  end

  # Pin the WAL read snapshot while writers are excluded. Application reads
  # remain possible. Release the writer reservation before copying DB pages.
  def copy_live(data, files)
    db_path = File.join(data, 'gate.sqlite')
    raise Invalid unless File.lstat(db_path).file? && File.lstat(db_path).nlink == 1
    SQLite3::Database.open(db_path, readonly: true) do |src|
      src.transaction do
        reserve_certificates(data) do
          Store.db.transaction(mode: :immediate) do
            src.get_first_value('SELECT 1 FROM records LIMIT 1')
            copy(data, files, skip: SKIP + SQLITE_FILES)
          end
        end
        target = File.join(files, 'gate.sqlite')
        File.open(target, 'wx', 0o600) {}
        SQLite3::Database.open(target) do |dest|
          backup = SQLite3::Backup.new(dest, 'main', src, 'main')
          begin
            raise Invalid, 'Incomplete database copy' unless backup.step(-1) == SQLite3::Constants::ErrorCode::DONE
          ensure
            backup.finish
          end
        end
      end
    end
  end

  def reserve_certificates(data, &block)
    certs = File.join(data, 'certificates')
    return yield unless File.exist?(certs)
    raise Invalid unless File.lstat(certs).directory?
    # Match the renewal worker's lock order. Skip a busy renewal rather
    # than waiting on an ACME network request while holding a DB lock.
    lock(File.join(certs, '.renewal.lock')) do
      lock(File.join(certs, '.management.lock')) do
        lock(File.join(certs, '.root.lock'), &block)
      end
    end
  end

  # Only regular files are ZIP entries. Directories and approved certificate
  # links come from the manifest, with links created last, never traversed.
  MAX_MANIFEST = 16 * 1024 * 1024
  MAX_BYTES = 16 * 1024 * 1024 * 1024

  def pack(staging, archive, index)
    raise Invalid if File.size(File.join(staging, 'manifest.json')) > MAX_MANIFEST
    remaining = MAX_BYTES
    Zip::OutputStream.open(archive) do |zip|
      zip.put_next_entry('manifest.json')
      zip.write(File.binread(File.join(staging, 'manifest.json')))
      index.fetch('entries').each do |path, (type, _)|
        validate_path(path)
        next unless type == 'file'
        name = "files/#{path}"
        File.open(File.join(staging, name), 'rb') do |src|
          remaining -= src.size
          raise Invalid if remaining.negative?
          zip.put_next_entry(Zip::Entry.new('', name, compression_level: Zlib::BEST_SPEED))
          IO.copy_stream(src, zip)
        end
      end
    end
    File.chmod(0o600, archive)
  rescue Zip::Error, Zlib::Error
    raise Invalid, 'Could not create ZIP backup'
  end

  def validate_path(path)
    raise Invalid if path.empty? || path.include?("\\") || path.include?("\0") ||
                     path.split('/', -1).any? { |part| ['', '.', '..'].include?(part) }
  end

  def unpack(location, dest)
    stat = File.lstat(location)
    raise Invalid unless stat.file? && stat.nlink == 1
    Zip::File.open(location) do |zip|
      meta = zip.find_entry('manifest.json')
      raise Invalid unless meta&.file? && meta.size <= MAX_MANIFEST
      raw = meta.get_input_stream { |stream| stream.read(MAX_MANIFEST + 1) }
      raise Invalid unless raw && raw.bytesize == meta.size
      index = JSON.parse(raw)
      raise Invalid unless index.is_a?(Hash) && index['version'] == 1 && index['entries'].is_a?(Hash)
      entries = index['entries']
      remaining = MAX_BYTES
      count = 1
      links = {}
      entries.keys.sort.each do |path|
        validate_path(path)
        target = File.join(dest, path)
        case entries[path]
        in ['dir', nil] then Dir.mkdir(target, 0o700)
        in ['link', String => link]
          label = path[%r{\Acertificates/(management|[0-9]+)\z}, 1]
          raise Invalid unless label && link.match?(%r{\A\.versions/#{label}/[0-9a-f]{32}\z})
          links[target] = link
        in ['file', String]
          entry = zip.find_entry("files/#{path}")
          raise Invalid unless entry&.file? && entry.size <= remaining
          remaining -= entry.size
          count += 1
          entry.get_input_stream do |input|
            File.open(target, 'wx', 0o600) do |out|
              raise Invalid unless IO.copy_stream(input, out, entry.size + 1) == entry.size
            end
          end
        else raise Invalid
        end
      end
      raise Invalid unless zip.size == count
      links.each { |target, link| File.symlink(link, target) }
      raise Invalid, 'Backup checksum mismatch' unless index == manifest(dest)
    end
  rescue Zip::Error, Zlib::Error, JSON::ParserError, EOFError, ArgumentError
    raise Invalid, 'Invalid ZIP backup'
  end

  def materialize(location, dest)
    return unpack(location, dest) if location.end_with?('.zip')
    copy(verify(location), dest)
    verify_copy(location, dest)
  end

  def check(location)
    return verify(location) unless location.end_with?('.zip')
    Dir.mktmpdir('.verify-', File.dirname(location)) { |tmp| unpack(location, tmp) }
  end

  def create(data, location, online: false)
    raise Invalid, 'Snapshot directory already exists' if File.exist?(location) || File.symlink?(location)
    Dir.mktmpdir('.snapshot-', File.dirname(location)) do |tmp|
      staging = File.join(tmp, 'backup')
      files = File.join(staging, 'files')
      FileUtils.mkdir_p(files, mode: 0o700)
      online ? copy_live(data, files) : copy(data, files, skip: SKIP)
      prepare(files)
      index = manifest(files)
      File.write(File.join(staging, 'manifest.json'), JSON.generate(index), perm: 0o600)
      if location.end_with?('.zip')
        archive = File.join(tmp, 'backup.zip')
        pack(staging, archive, index)
        File.rename(archive, location)
      else
        File.rename(staging, location)
      end
    end
  end

  def restore(data, location)
    raise Invalid, 'Restore into an empty data volume only' unless Dir.children(data) == ['.offline.lock']
    Dir.mktmpdir('.restore-', data) do |tmp|
      materialize(location, tmp)
      prepare(tmp)
      # Publish the database last. Never overwrite an existing installation.
      Dir.children(tmp).sort_by { |name| name == 'gate.sqlite' ? 1 : 0 }.each do |name|
        File.rename(File.join(tmp, name), File.join(data, name))
      end
    end
  end
end
