# frozen_string_literal: true

require 'time'
require_relative 'backup_restore'
require_relative 'maintenance'
require_relative 'logbook'

module Backups
  extend self
  class WrongPassword < StandardError; end
  CHECK_INTERVAL = 3600
  INTERVALS = { 'off' => 0, 'hourly' => 3600, 'daily' => 86_400, 'weekly' => 604_800 }.freeze
  NAME = /\A(\d{8}T\d{6}Z)-(manual|scheduled)-[0-9a-f]{12}(?:\.zip)?\z/

  def policy
    Store.all('backup_policy').first || { 'interval' => 'off', 'keep' => 7 }
  end

  def root
    path = File.join(Store.data, 'backups')
    begin
      Dir.mkdir(path, 0o700)
    rescue Errno::EEXIST
      # Existing bind mounts can have inherited permissions.
    end
    raise BackupSnapshot::Invalid unless File.lstat(path).directory?
    File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |dir|
      stat = dir.stat
      raise BackupSnapshot::Invalid unless stat.directory? && stat.uid == Process.euid
      dir.chmod(0o700) unless stat.mode & 0o7777 == 0o700
      current = File.lstat(path)
      raise BackupSnapshot::Invalid unless current.directory? && current.dev == stat.dev && current.ino == stat.ino &&
                                          current.uid == Process.euid && current.mode & 0o7777 == 0o700
    end
    path
  end

  def entries
    dir = root
    Dir.children(dir).sort.reverse.filter_map do |name|
      match = NAME.match(name)
      next unless match
      stat = File.lstat(File.join(dir, name))
      next unless name.end_with?('.zip') ? stat.file? && stat.nlink == 1 : stat.directory?
      { name: name, created: Time.strptime(match[1], '%Y%m%dT%H%M%S%Z').to_i, type: match[2] }
    rescue Errno::ENOENT, ArgumentError
      nil
    end
  end

  def perform(params, user, password: nil, code: nil, ip: nil)
    raise Management::Forbidden unless user && user['enabled'] && user['admin']
    actor = user.fetch('username')
    lock do
      raise BackupSnapshot::Busy if BackupRestore.pending?(Store.data)
      case params['action']
      when 'schedule'
        frequency = params['interval']
        count = params['keep'].to_s
        unless INTERVALS.key?(frequency) && count.match?(/\A[0-9]{1,3}\z/) && count.to_i.between?(1, 100)
          raise ArgumentError, 'Select a schedule and keep between 1 and 100 scheduled snapshots.'
        end
        schedule = policy
        next_run = frequency == 'off' ? nil : Time.now.to_i + INTERVALS.fetch(frequency)
        Store.save('backup_policy', schedule.merge('interval' => frequency, 'keep' => count.to_i,
                                                   'next' => next_run, 'failure' => nil))
        audit(actor, "Changed backup schedule to #{frequency}")
      when 'create'
        name = create('manual', Time.now.to_i)
        audit(actor, "Created backup #{name}")
      when 'verify', 'delete', 'restore'
        name = params['backup_id']
        raise ArgumentError, 'Select an existing snapshot.' unless name.is_a?(String) && entries.any? { |e| e[:name] == name }
        if params['action'] == 'restore'
          raise ArgumentError, 'Confirm the restore warning.' unless params['ack'] == '1'
          # Only the sealed form handler can supply the verified password.
          raise Management::Forbidden unless ip && password.is_a?(String)
          valid = Identity.confirm_credentials?(user, password, code)
          raise WrongPassword unless Access.attempt('admin', ip, valid)
          Maintenance.restore do
            BackupRestore.stage(Store.data, File.join(root, name), actor) do
              safety = create('manual', Time.now.to_i)
              audit(actor, "Requested restore of #{name}. Safety snapshot #{safety}.")
              safety
            end
          end
        elsif params['action'] == 'verify'
          BackupSnapshot.check(File.join(root, name))
          Store.save('backup_policy', policy.merge('verified' => name, 'verified_at' => Time.now.to_i))
          audit(actor, "Verified backup #{name}")
        else
          remove(name)
          audit(actor, "Deleted backup #{name}")
        end
      else
        raise ArgumentError, 'Unknown backup action.'
      end
    end
  rescue BackupSnapshot::Busy
    raise ArgumentError, 'A backup or certificate operation is in progress. Try again shortly.'
  rescue BackupSnapshot::Invalid, SystemCallError, IOError, SQLite3::Exception, JSON::ParserError
    raise ArgumentError, 'Backup operation failed. Check storage permissions, available space and snapshot integrity.'
  end

  def hourly_check
    Logbook.retention(now: Time.now.to_i)
    tick
  end

  def tick(now = Time.now.to_i)
    return unless due?(policy, now)
    lock do
      next if BackupRestore.pending?(Store.data)
      schedule = policy
      next unless due?(schedule, now)
      begin
        name = create('scheduled', now)
        interval = INTERVALS.fetch(schedule.fetch('interval'))
        # Skip missed periods after an outage without shifting the original cadence.
        previous = schedule.fetch('next')
        following = previous + ((now - previous) / interval + 1) * interval
        stale = entries.select { |e| e[:type] == 'scheduled' }.drop(schedule.fetch('keep'))
        stale.each { |e| remove(e[:name]) unless e[:name] == name }
        Store.save('backup_policy', schedule.merge('next' => following, 'failure' => nil))
        audit('scheduler', "Created backup #{name}")
      rescue BackupSnapshot::Busy
        # A certificate update is in progress. Retry on the next worker tick.
        nil
      rescue StandardError
        Store.save('backup_policy', schedule.merge('failure' => now))
        audit('scheduler', 'Scheduled backup failed')
      end
    end
  rescue BackupSnapshot::Busy
    nil
  end

  private

  def due?(schedule, now)
    schedule['interval'] != 'off' && schedule['next'] && schedule['next'] <= now &&
      (!schedule['failure'] || schedule['failure'] + CHECK_INTERVAL <= now)
  end

  def lock(&block)
    BackupSnapshot.lock(File.join(Store.data, '.backups.lock'), &block)
  end

  def audit(actor, action)
    Store.save('audit', 'at' => Time.now.to_i, 'actor' => actor, 'action' => action, 'scope' => 'admin')
  end

  def create(type, at)
    name = "#{Time.at(at).utc.strftime('%Y%m%dT%H%M%SZ')}-#{type}-#{SecureRandom.hex(6)}.zip"
    BackupSnapshot.create(Store.data, File.join(root, name), online: true)
    name
  end

  def remove(name)
    raise BackupSnapshot::Invalid unless NAME.match?(name)
    dir = File.join(root, name)
    if name.end_with?('.zip')
      raise BackupSnapshot::Invalid unless File.lstat(dir).file?
      return File.unlink(dir)
    end
    raise BackupSnapshot::Invalid unless File.lstat(dir).directory? &&
      File.lstat(File.join(dir, 'manifest.json')).file? && File.lstat(File.join(dir, 'files')).directory?
    FileUtils.remove_entry_secure(dir)
  end
end
