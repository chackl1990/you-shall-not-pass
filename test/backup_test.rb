# frozen_string_literal: true

require 'minitest/autorun'
require 'open3'
require 'tmpdir'
require_relative '../lib/store'

class BackupTest < Minitest::Test
  def setup
    @tmp = Dir.mktmpdir('gate-backup')
    @data = File.join(@tmp, 'data')
    @backup = File.join(@tmp, 'backup')
    @dest = File.join(@tmp, 'restored')
    Dir.mkdir(@dest)
    Store.setup(@data)
    Store.save('hosts', 'name' => 'example.test')
    Store.db.create_table(:identities) { Integer :uid }
    Store.db[:identities].insert(uid: 9)
    Store.db.disconnect
  end

  def teardown
    Store.db.disconnect
    FileUtils.remove_entry(@tmp)
  end

  def run_backup(cmd, dir = @data, path = @backup)
    Open3.capture2e({ 'DATA' => dir }, RbConfig.ruby, File.expand_path('../bin/backup', __dir__), cmd, path)
  end

  def test_round_trip_with_certificate_and_revocation
    cert = File.join(@data, 'certificates')
    rel = ".versions/11/#{'a' * 32}"
    FileUtils.mkdir_p(File.join(cert, rel))
    File.symlink(rel, File.join(cert, '11'))
    out, status = run_backup('create')
    assert status.success?, out
    assert_equal 0o700, File.stat(@backup).mode & 0o777
    assert_equal 0o600, File.stat(File.join(@backup, 'files/master.key')).mode & 0o777
    refute run_backup('restore').last.success?
    out, status = run_backup('restore', @dest)
    assert status.success?, out
    assert_equal rel, File.readlink(File.join(@dest, 'certificates/11'))
    Store.setup(@dest)
    assert_equal 'example.test', Store.all('hosts').first.fetch('name')
    assert_empty Store.db[:identities].all
    Store.setup(@data)
    assert_equal 1, Store.db[:identities].count
  end

  def test_busy_or_unsafe
    File.open(File.join(@data, '.offline.lock'), 'w') do |lock|
      lock.flock(File::LOCK_EX)
      refute run_backup('create').last.success?
    end
    File.symlink('/etc', File.join(@data, 'unsafe'))
    refute run_backup('create').last.success?
    refute File.exist?(@backup)
  end

  def test_rejects_modified_snapshot
    out, status = run_backup('create')
    assert status.success?, out
    File.write(File.join(@backup, 'files/master.key'), 'x' * 32)
    refute run_backup('restore', @dest).last.success?
    refute File.exist?(File.join(@dest, 'gate.sqlite'))
  end
end
