# frozen_string_literal: true

require_relative 'backup_snapshot'

# The service holds .offline.lock across boot and start. Stage a verified copy
# online, but never move a database beneath an open SQLite connection.
module BackupRestore
  extend self
  CONTENT = %w[master.key certificates country.mmdb providers gate.sqlite].freeze
  MANAGED = (CONTENT + BackupSnapshot::SQLITE_FILES + %w[nginx acme run]).uniq.freeze

  def path(data) = File.join(data, '.ysnp-restore')
  def pending?(data) = File.exist?(path(data)) || File.symlink?(path(data))

  def stage(data, snapshot, actor)
    raise BackupSnapshot::Busy if pending?(data)
    source = BackupSnapshot.verify(snapshot)
    Dir.mktmpdir('.prepare-', File.dirname(snapshot)) do |work|
      staging = File.join(work, 'restore')
      files = File.join(staging, 'files')
      FileUtils.mkdir_p(files, mode: 0o700)
      BackupSnapshot.copy(source, files)
      BackupSnapshot.verify_copy(snapshot, files)
      BackupSnapshot.prepare(files)
      SQLite3::Database.open(File.join(files, 'gate.sqlite'), readonly: true) do |db|
        admin = db.execute("SELECT payload FROM records WHERE kind='users'").any? do |row|
          user = JSON.parse(row.first)
          user['enabled'] && user['admin'] && !user['password_hash'].to_s.empty?
        end
        raise ArgumentError, 'This snapshot has no enabled administrator with a password.' unless admin
      end
      File.write(File.join(staging, 'manifest.json'), JSON.generate(BackupSnapshot.manifest(files)), perm: 0o600)
      safety = yield
      info = { 'snapshot'=>File.basename(snapshot), 'safety'=>safety, 'actor'=>actor }
      File.write(File.join(staging, 'request.json'), JSON.generate(info), perm: 0o600)
      File.rename(staging, path(data))
    end
  end

  def activate(data)
    return unless pending?(data)
    job = path(data)
    stat = File.lstat(job)
    raise BackupSnapshot::Invalid unless stat.directory? && stat.owned? && (stat.mode & 0o077).zero?
    previous = File.join(job, 'previous')
    info = JSON.parse(File.read(File.join(job, 'request.json')))
    if File.directory?(previous)
      rollback(data, previous)
      return info.merge('failed'=>true)
    end
    begin
      files = BackupSnapshot.verify(job)
      original = MANAGED & Dir.children(data)
      File.write(File.join(job, 'original.json'), JSON.generate(original), perm: 0o600)
      # Creating previous marks the trial. A later boot rolls it back if
      # management, certificate setup or nginx -t never reached confirmation.
      Dir.mkdir(previous, 0o700)
      original.each { |name| File.rename(File.join(data, name), File.join(previous, name)) }
      (CONTENT & Dir.children(files)).each { |name| File.rename(File.join(files, name), File.join(data, name)) }
      info
    rescue BackupSnapshot::Invalid, SystemCallError, JSON::ParserError, IOError => e
      warn "Restore could not be activated (#{e.class}). Keeping previous data."
      File.directory?(previous) ? rollback(data, previous) : discard(data)
      info.merge('failed'=>true)
    end
  end

  def rollback(data, previous)
    original = JSON.parse(File.read(File.join(path(data), 'original.json')))
    MANAGED.each do |name|
      saved = File.join(previous, name)
      # An absent original is either untouched or already rolled back.
      next if original.include?(name) && !File.exist?(saved) && !File.symlink?(saved)
      live = File.join(data, name)
      FileUtils.remove_entry(live) if File.exist?(live) || File.symlink?(live)
      File.rename(saved, live) if original.include?(name)
    end
    discard(data)
  end

  def discard(data)
    Dir.mktmpdir('.finished-', File.join(data, 'backups')) do |dir|
      File.rename(path(data), File.join(dir, 'restore'))
    end
  end

  def confirm(info)
    return unless info
    status = info['failed'] ? 'Rolled back failed restore of' : 'Restored'
    message = "#{status} #{info['snapshot']}. Safety snapshot #{info['safety']}."
    Store.save('audit', 'at'=>Time.now.to_i, 'actor'=>info['actor'], 'action'=>message, 'scope'=>'admin')
    discard(Store.data) unless info['failed']
    Logbook.management(message)
  end
end
