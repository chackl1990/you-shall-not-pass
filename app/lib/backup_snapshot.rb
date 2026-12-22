# frozen_string_literal: true

require 'digest'
require 'tmpdir'
require_relative 'store'

# Shared snapshot format for stopped installations and the live worker.
# This code must never reopen the application's Store against the copy.
module BackupSnapshot
  extend self
  class Invalid < StandardError; end
  class Busy < StandardError; end

  SKIP = %w[.offline.lock .backups.lock .ysnp-restore backups run nginx acme logs access-logs gate.sqlite-shm].freeze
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

  def create(data, location, online: false)
    raise Invalid, 'Snapshot directory already exists' if File.exist?(location) || File.symlink?(location)
    Dir.mktmpdir('.snapshot-', File.dirname(location)) do |tmp|
      staging = File.join(tmp, 'backup')
      files = File.join(staging, 'files')
      FileUtils.mkdir_p(files, mode: 0o700)
      online ? copy_live(data, files) : copy(data, files, skip: SKIP)
      prepare(files)
      File.write(File.join(staging, 'manifest.json'), JSON.generate(manifest(files)), perm: 0o600)
      File.rename(staging, location)
    end
  end

  def restore(data, location)
    raise Invalid, 'Restore into an empty data volume only' unless Dir.children(data) == ['.offline.lock']
    files = verify(location)
    Dir.mktmpdir('.restore-', data) do |tmp|
      copy(files, tmp)
      verify_copy(location, tmp)
      prepare(tmp)
      # Publish the database last. Never overwrite an existing installation.
      Dir.children(tmp).sort_by { |name| name == 'gate.sqlite' ? 1 : 0 }.each do |name|
        File.rename(File.join(tmp, name), File.join(data, name))
      end
    end
  end
end
