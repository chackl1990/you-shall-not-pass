# frozen_string_literal: true

require 'open3'
require 'rack/mock'
require_relative 'helper'
require_relative '../lib/app'
require_relative '../lib/backups'

class BackupsTest < GateTest
  def setup
    super
    @admin = Store.save('users', 'username' => 'operator', 'admin' => true, 'enabled' => true)
    @manager = Store.save('users', 'username' => 'manager', 'enabled' => true)
    @host = Store.save('hosts', 'name' => 'before', 'manager_ids' => [@manager['id']])
  end

  def action(name, fields = {})
    Backups.perform({ 'action' => name }.merge(fields), @admin)
  end

  def test_hourly_cleanup_precedes_the_backup_check
    assert_equal 3600, Backups::CHECK_INTERVAL
    now = Time.now.to_i
    Store.save('settings', Store.settings.merge('retention' => 1, 'monitoring_enabled' => false))
    %w[audit login_logs].each { |kind| Store.save(kind, 'at' => now) }
    rows = Store.db[:records].where(kind: %w[audit login_logs])
    rows.update(updated: now - 90_000)
    Store.save('login_logs', 'at' => now - 90_000)
    Store.save('login_logs', 'at' => now)
    assert_equal 4, rows.count
    checks = []
    Backups.stub(:tick, -> { checks << rows.count }) { Backups.hourly_check }
    assert_equal [1], checks
    assert_equal [now], Store.all('login_logs').map { |row| row['at'] }
  end

  def test_repairs_owner_permissions_without_following_links
    path = File.join(Store.data, 'backups')
    Dir.mkdir(path)
    File.chmod(0o755, path)
    assert_empty Backups.entries
    assert_equal 0o700, File.stat(path).mode & 0o777
    File.rename(path, path + '.old')
    File.chmod(0o755, path + '.old')
    File.symlink(path + '.old', path)
    assert_raises(BackupSnapshot::Invalid) { Backups.root }
    assert_equal 0o755, File.stat(path + '.old').mode & 0o777
  end

  def test_online_snapshot_preserves_data_and_revokes_only_copied_sessions
    token = Identity.issue('admin', Store.settings, @admin, remember: true)
    before = File.read(Certificates.paths(nil).first)
    runtime = RuntimeDirectory.prepare_nginx(Store.data)
    File.write(File.join(runtime, 'nginx.pid'), '123')
    LogFiles.write('ruby_management', 'Before backup')
    action('create')
    first = Backups.entries.first.fetch(:name)
    snapshot = File.join(Backups.root, first)
    Store.save('hosts', @host.merge('name' => 'after'))
    assert Identity.session('admin', Store.settings, token)
    assert_equal 'after', Store.get('hosts', @host['id']).fetch('name')
    action('verify', 'backup_id' => first)
    assert_equal first, Backups.policy['verified']
    assert first.end_with?('.zip')
    assert_equal 0o600, File.stat(snapshot).mode & 0o777
    Zip::File.open(snapshot) do |zip|
      assert zip.find_entry('files/gate.sqlite')
      refute zip.any? { |entry| entry.name.start_with?('files/logs/', 'files/backups/', 'files/nginx-run/') }
    end
    Dir.mktmpdir do |dest|
      out, status = Open3.capture2e({ 'DATA' => dest }, RbConfig.ruby, File.expand_path('../bin/backup', __dir__),
                                    'restore', snapshot)
      assert status.success?, out
      SQLite3::Database.open(File.join(dest, 'gate.sqlite')) do |db|
        assert_equal 0, db.get_first_value('SELECT count(*) FROM identities')
        assert_equal 'before', JSON.parse(db.get_first_value("SELECT payload FROM records WHERE kind='hosts'")).fetch('name')
      end
      assert_equal before, File.read(File.join(dest, 'certificates/live/management/fullchain.pem'))
    end
    assert Identity.session('admin', Store.settings, token)
  end

  def test_wal_read_point_is_pinned_before_concurrent_writes
    original = SQLite3::Backup.method(:new)
    copy_with_writer = lambda do |*args|
      # During page copy, writers must be free to commit. A later update
      # cannot leak into the database paired with the files already captured.
      Thread.new { Store.save('hosts', @host.merge('name' => 'during')) }.value
      original.call(*args)
    end
    SQLite3::Backup.stub(:new, copy_with_writer) { action('create') }
    assert_equal 'during', Store.get('hosts', @host['id']).fetch('name')
    db_path = File.join(@tmp, 'test-copy.sqlite')
    Zip::File.open(File.join(Backups.root, Backups.entries.first[:name])) do |zip|
      File.binwrite(db_path, zip.read('files/gate.sqlite'))
    end
    SQLite3::Database.open(db_path, readonly: true) do |db|
      row = db.get_first_value("SELECT payload FROM records WHERE kind='hosts'")
      assert_equal 'before', JSON.parse(row).fetch('name')
    end
  end

  def test_intervals_keep_only_scheduled_snapshots_and_do_not_recurse
    assert_equal 'off', Backups.policy['interval']
    Backups.tick
    assert_empty Backups.entries
    action('create')
    manual = Backups.entries.first
    action('schedule', 'interval' => 'hourly', 'keep' => '2')
    due = Backups.policy['next']
    Backups.tick(due - 1)
    assert_equal [manual], Backups.entries
    Backups.tick(due)
    Backups.tick(due)
    assert_equal 2, Backups.entries.size
    Backups.tick(due + 3600)
    Backups.tick(due + 7200)
    assert_equal [due + 7200, due + 3600], Backups.entries.select { |i| i[:type] == 'scheduled' }.map { |i| i[:created] }
    assert_includes Backups.entries, manual
    Backups.entries.each do |e|
      assert e[:name].end_with?('.zip')
      action('verify', 'backup_id' => e[:name])
    end
    action('schedule', 'interval' => 'off', 'keep' => '1')
    Backups.tick(due + 86_400)
    assert_equal 3, Backups.entries.size
    action('delete', 'backup_id' => manual[:name])
    refute_includes Backups.entries, manual
  end

  def test_busy_or_failed_jobs_leave_the_previous_snapshot_in_place
    action('schedule', 'interval' => 'daily', 'keep' => '1')
    due = Backups.policy['next']
    Backups.tick(due)
    previous = Backups.entries
    assert_equal 1, previous.size
    due += 86_400
    BackupSnapshot.lock(File.join(@tmp, '.backups.lock')) do
      assert_raises(ArgumentError) { action('create') }
      Backups.tick(due)
    end
    BackupSnapshot.lock(File.join(@tmp, 'certificates/.renewal.lock')) do
      assert_raises(ArgumentError) { action('create') }
      Backups.tick(due)
    end
    assert_equal previous, Backups.entries
    bad = File.join(@tmp, 'unsafe')
    File.symlink('/etc', bad)
    Backups.tick(due)
    assert_equal due, Backups.policy['failure']
    File.unlink(bad)
    Backups.tick(due + 3599)
    assert_equal previous, Backups.entries
    Backups.tick(due + 3600)
    assert_nil Backups.policy['failure']
    assert_equal 1, Backups.entries.length
    refute_equal previous, Backups.entries
    assert_equal Backups.entries.map { |e| e[:name] }, Dir.children(Backups.root)
  end

  def corrupt_key(name)
    Zip::File.open(File.join(Backups.root, name)) do |zip|
      zip.get_output_stream('files/master.key') { |io| io.write('x' * 32) }
    end
  end

  def test_legacy_folder_and_invalid_zip_paths
    legacy = '20261222T123456Z-manual-012345abcdef'
    BackupSnapshot.create(@tmp, File.join(Backups.root, legacy), online: true)
    action('verify', 'backup_id' => legacy)
    action('delete', 'backup_id' => legacy)
    assert_empty Backups.entries
    name = legacy + '.zip'
    Zip::OutputStream.open(File.join(Backups.root, name)) do |zip|
      zip.put_next_entry('manifest.json')
      zip.write(JSON.generate('version'=>1, 'entries'=>{'../escaped'=>['dir', nil]}))
    end
    assert_raises(ArgumentError) { action('verify', 'backup_id'=>name) }
    refute File.exist?(File.join(Backups.root, 'escaped'))
  end

  def test_rejects_tampering_and_path_injection
    action('create')
    first = Backups.entries.first[:name]
    assert_raises(ArgumentError) { action('delete', 'backup_id' => '..') }
    assert_raises(ArgumentError) { action('verify', 'backup_id' => '../gate.sqlite') }
    assert_raises(ArgumentError) { action('schedule', 'interval' => 'daily', 'keep' => '0') }
    assert_raises(ArgumentError) { action('schedule', 'interval' => 'invalid', 'keep' => '9') }
    corrupt_key(first)
    assert_raises(ArgumentError) { action('verify', 'backup_id' => first) }
    assert_nil Backups.policy['verified']
    assert_raises(Management::Forbidden) { Backups.perform({ 'action' => 'create' }, @manager) }
  end

  def prepare_restore
    @admin = Store.save('users', @admin.merge('password_hash'=>Identity.password_hash('correct-test-password')))
    action('create')
    Store.save('hosts', @host.merge('name'=>'after'))
    {'action'=>'restore', 'backup_id'=>Backups.entries.first[:name], 'ack'=>'1'}
  end

  def submit_restore(params, password: 'correct-test-password')
    Backups.perform(params, @admin, password: password, ip: '192.0.2.3')
  end

  def test_restore_rejects_bad_requests_before_scheduling
    params = prepare_restore
    Maintenance.stub(:enabled?, true) do
      assert_raises(Management::Forbidden) { Backups.perform(params, @manager) }
      assert_raises(Management::Forbidden) { Backups.perform(params, @admin) }
      assert_raises(ArgumentError) { submit_restore(params.merge('ack'=>'0')) }
      assert_raises(ArgumentError) { submit_restore(params.merge('backup_id'=>'../')) }
      assert_raises(Backups::WrongPassword) { submit_restore(params, password: 'wrong') }
      assert_equal false, Store.recent('login_logs').first['success']
      Maintenance.stub(:required, ['docker']) { assert_raises(ArgumentError) { submit_restore(params) } }
      corrupt_key(params['backup_id'])
      assert_raises(ArgumentError) { submit_restore(params) }
      refute BackupRestore.pending?(@tmp)
      refute Updates.busy?
      refute Maintenance.restarting?
      assert_equal 1, Backups.entries.size
      assert_equal 'after', Store.get('hosts', @host['id'])['name']
    end
  end

  def test_unconfirmed_restore_rolls_back_before_next_start
    params = prepare_restore
    FileUtils.mkdir_p(File.join(@tmp, 'nginx'))
    previous = File.join(@tmp, 'nginx/nginx.conf')
    File.write(previous, 'previous')
    untouched = File.join(@tmp, 'operator-data')
    File.write(untouched, 'keep')
    Maintenance.stub(:enabled?, true) { submit_restore(params) }
    assert_equal 'docker', Maintenance.restart_target
    assert_raises(ArgumentError) { action('delete', 'backup_id'=>params['backup_id']) }
    assert_equal 2, Backups.entries.size
    assert_equal 'after', Store.get('hosts', @host['id'])['name']
    Store.db.disconnect
    trial = BackupRestore.activate(@tmp)
    assert_equal params['backup_id'], trial['snapshot']
    refute File.exist?(previous)
    Store.setup(@tmp)
    assert_equal 'before', Store.get('hosts', @host['id'])['name']
    Store.db.disconnect
    # Simulate an interrupted launch, including a new transient database file.
    File.write(File.join(@tmp, 'gate.sqlite-wal'), 'partial')
    rolled_back = BackupRestore.activate(@tmp)
    assert rolled_back['failed']
    refute BackupRestore.pending?(@tmp)
    assert_equal 'keep', File.read(untouched)
    assert_equal 'previous', File.read(previous)
    Store.setup(@tmp)
    assert_equal 'after', Store.get('hosts', @host['id'])['name']
    assert_equal 2, Backups.entries.size
  ensure
    Maintenance.instance_variable_set(:@deadline, nil)
    Updates.release
  end

  def test_restored_bytes_checked_again_after_docker_exit
    params = prepare_restore
    Maintenance.stub(:enabled?, true) { submit_restore(params) }
    Store.db.disconnect
    File.write(File.join(BackupRestore.path(@tmp), 'files/master.key'), 'bad')
    capture_io { assert BackupRestore.activate(@tmp)['failed'] }
    refute BackupRestore.pending?(@tmp)
    Store.setup(@tmp)
    assert_equal 'after', Store.get('hosts', @host['id'])['name']
  ensure
    Maintenance.instance_variable_set(:@deadline, nil)
    Updates.release
  end

  def test_management_console_admin_only_and_csrf
    app = Rack::MockRequest.new(App.new)
    request = lambda do |user, verb, params|
      token = Identity.issue('admin', Store.settings, user)
      cookie = "__Host-s_#{Identity.digest('admin')[0,12]}=#{token}; __Host-csrf=#{'a' * 64}"
      app.request(verb, 'https://portal.test/backups', 'HTTP_X_GATE_SCOPE' => 'admin',
                  'HTTP_X_GATE_IP' => '192.0.2.17', 'HTTP_COOKIE' => cookie, params: params)
    end
    params = { 'action' => 'create', '_csrf' => 'a' * 64 }
    assert_equal 403, request.call(@manager, 'GET', {}).status
    assert_equal 403, request.call(@manager, 'POST', params).status
    assert_equal 403, request.call(@admin, 'POST', { 'action' => 'create' }).status
    assert_empty Backups.entries
    assert_equal 303, request.call(@admin, 'POST', params).status
    restore = params.merge('action'=>'restore', 'backup_id'=>Backups.entries.first[:name],
                           'ack'=>'1', 'password'=>'unsealed')
    assert_equal 403, request.call(@manager, 'POST', restore).status
    assert_equal 403, request.call(@admin, 'POST', restore.reject { |key, _| key == '_csrf' }).status
    assert_equal 422, request.call(@admin, 'POST', restore).status
    refute BackupRestore.pending?(@tmp)
    page = request.call(@admin, 'GET', {})
    assert_equal 200, page.status
    assert_includes page.body, Backups.entries.first[:name]
    refute_includes page.body, Store.settings.fetch('check')
    refute_includes page.body, 'BEGIN PRIVATE KEY'
  end
end
