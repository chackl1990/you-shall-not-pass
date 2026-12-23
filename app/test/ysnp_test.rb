# frozen_string_literal: true

require 'io/console'
require 'open3'
require 'pty'
require_relative 'helper'
require_relative '../lib/identity'

class YsnpTest < GateTest
  CLI = File.expand_path('../bin/ysnp', __dir__)

  def invoke(*args, data: @tmp)
    Open3.capture3({'DATA'=>data, 'NPM_DIR'=>File.join(@tmp, 'npm')}, RbConfig.ruby, CLI, *args)
  end

  def run_ok(*args, **options)
    out, err, status = invoke(*args, **options)
    assert status.success?, err
    out
  end

  def test_help_and_rejected_arguments_never_open_the_volume
    text = run_ok('--help')
    assert_equal text, run_ok
    %w[setup-token healthcheck status unlock unblock reset-management reset-password backup migration].each do |name|
      assert_includes text, name
    end
    [%w[../bin/start], %w[setup-token extra], %w[healthcheck extra], %w[unlock 1], %w[unblock 1],
     %w[reset-password owner private-input --confirm], %w[reset-management], %w[backup delete x],
     %w[migration execute]].each do |args|
      out, err, status = invoke(*args)
      assert_equal 2, status.exitstatus
      assert_empty out
      refute_includes err, 'private-input'
    end
    refute File.exist?(File.join(@tmp, '.offline.lock'))
  end

  def test_offline_commands_refuse_an_active_volume
    File.open(File.join(@tmp, '.offline.lock'), 'w') do |lock|
      lock.flock(File::LOCK_EX)
      [%w[status], ['backup', 'create', "#{@tmp}.zip"], %w[migration preview]].each do |args|
        _, err, status = invoke(*args)
        refute status.success?
        assert_includes err, 'Stop YouShallNotPass'
      end
    end
  end

  def test_status_and_confirmed_recovery
    lock = Store.save('locks', 'scope'=>'admin', 'type'=>'hard', 'rule'=>'192.0.2.1')
    Store.save('settings', Store.settings.merge('global_ids'=>[17], 'management_domain'=>'console.test'))
    status = JSON.parse(run_ok('status'))
    assert_equal [lock['id']], status['locks'].map { |row| row['id'] }
    run_ok('unlock', lock['id'].to_s, '--confirm')
    run_ok('unblock', '17', '--confirm')
    run_ok('reset-management', '--confirm')
    assert_empty Store.all('locks')
    assert_empty Store.settings['global_ids']
    assert_nil Store.settings['management_domain']
    assert_equal ['offline-recovery'] * 3, Store.all('audit').map { |entry| entry['actor'] }
  end

  def test_reset_password_keeps_terminal_prompts_and_revokes_sessions
    admin = Store.save('users', 'username'=>'owner', 'admin'=>true, 'enabled'=>true, 'totp_secret'=>'old')
    Identity.issue('admin', Store.settings, admin)
    refute invoke('reset-password', 'owner', '--confirm').last.success?
    password = SecureRandom.urlsafe_base64(24)
    args = [RbConfig.ruby, CLI, 'reset-password', 'owner', '--reset-totp', '--confirm']
    PTY.open do |master, slave|
      slave.echo = false
      master.puts(password, password)
      output = IO.popen({'DATA'=>@tmp}, args, in:slave, err:[:child, :out], &:read)
      assert $?.success?
      assert output.include?('New password') && output.include?('Repeat password')
      refute output.include?(password)
    end
    changed = Store.get('users', admin['id'])
    assert Identity.matches?(changed['password_hash'], password)
    assert changed['totp_required']
    refute changed['totp_secret']
    assert_empty Identity.identities.all
  end

  def test_backup_and_restore_with_spaces_in_path
    Store.db.disconnect
    Dir.mktmpdir do |dir|
      archive = File.join(dir, 'private copy.zip')
      dest = File.join(dir, 'restored')
      Dir.mkdir(dest)
      run_ok('backup', 'create', archive)
      refute invoke('backup', 'restore', archive).last.success?
      run_ok('backup', 'restore', archive, data:dest)
      assert File.file?(File.join(dest, 'gate.sqlite'))
    end
  end

  def test_migration_separates_preview_and_import
    Store.save('users', 'username'=>'owner', 'admin'=>true, 'enabled'=>true)
    Dir.mkdir(File.join(@tmp, 'npm'))
    path = File.join(@tmp, 'npm', 'database.sqlite')
    SQLite3::Database.open(path) do |db|
      db.execute('CREATE TABLE proxy_host (id INTEGER, domain_names TEXT, forward_host TEXT, forward_port INTEGER)')
      db.execute('INSERT INTO proxy_host VALUES (1, ?, ?, 80)', ['["test.example"]', 'host'])
    end
    before = File.binread(path)
    assert_equal 1, JSON.parse(run_ok('migration', 'preview')).dig('counts', 'hosts')
    assert_empty Store.all('hosts')
    run_ok('migration', 'import')
    assert_equal [false], Store.all('hosts').map { |row| row['enabled'] }
    assert_equal before, File.binread(path)
  end
end
