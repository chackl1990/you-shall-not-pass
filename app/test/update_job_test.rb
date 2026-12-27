# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/update_worker'
require_relative '../lib/updates'
require_relative '../lib/runtime_patch'
require_relative 'signature_fixture'

class UpdateJobTest < Minitest::Test
  include SignatureFixture
  SHA = 'f' * 40

  def test_protocol_is_closed_and_never_takes_paths
    UpdateJob.stub(:launch, ->(*) { flunk 'Unexpected child' }) do
      ['app-stage main', "app-stage #{SHA}\n", "app-stage ../#{SHA}", 'patch-nginx-update',
       'patch-ruby-force', 'gems-install', 'gems-update --all', 'gems-update a b', 'gems-update ../x', 'gems-check /data', 'patch-nginx-check; id',
       'patch-nginx-activate /tmp', "patch-nginx-build\0", 'patch-any-build', ''].each do |command|
        assert_equal 'unsafe', UpdateJob.run(command)
      end
      Isolation.stub(:blocked?, true) { assert_equal 'unsafe', UpdateJob.run('gems-update') }
    end
  end

  def test_shutdown_interrupts_the_workers_private_process_group_without_restarting_it
    # Shutdown is permanent for the supervisor. Keep that state in a child.
    pid = fork do
      original = Process.method(:spawn)
      ready = Queue.new
      script = <<~'WORKER'
        exit 1 unless Process.pid == Process.getpgrp
        trap('TERM') { exit! 1 }
        IO.for_fd(3, 'w').syswrite('1')
        sleep 8
      WORKER
      fixture = lambda do |env, ruby, *args, **options|
        original.call(env, ruby, '--disable=all', '-e', script, **options)
      end
      Process.stub(:spawn, fixture) do
        worker = Thread.new { UpdateJob.run('patch-ruby-check') { |on| ready << on } }
        exit! 2 unless ready.pop(timeout: 3)
        UpdateJob.cancel!
        exit! 3 unless worker.join(3) && worker.value == 'failed'
        exit! 4 unless UpdateJob.run('patch-ruby-check') == 'failed'
      end
      exit! 0
    end
    status = Process.wait2(pid).last
    assert status.success?, status.inspect
  end

  def test_profile_writes_only_in_private_scratch_and_never_allows_the_data_volume
    Dir.mktmpdir do |work|
      Dir.mktmpdir do |target|
        ["app-stage #{SHA}", 'patch-ruby-build', 'patch-nginx-check'].each do |command|
          rules = UpdateWorker.rules(command, work, target).to_h
          refute rules.keys.any? { |p| p == '/' || p.start_with?('/data', '/migration') }
          if command == 'patch-nginx-check'
            refute rules.key?(UpdateJob::APP)
            assert_equal Isolation::READ_FILE, rules.fetch("#{UpdateJob::APP}/bin/build-patch")
          else
            assert_equal Isolation::READ, rules.fetch(UpdateJob::APP)
          end
          assert_equal [work, target].sort, rules.filter_map { |path, mask|
            path if path != '/dev/null' && (mask & Isolation::WRITE).positive?
          }.sort
          assert_equal command == 'patch-ruby-build', (rules[work] & Isolation::EXEC).positive?
          assert_equal command == 'patch-ruby-build', (rules[work] & (1 << 9)).positive?
          assert_equal 0, rules[work] & (1 << 10)
        end
      end
    end
  end

  def test_kernel_denies_private_data_and_application_writes_but_permits_staging
    return if Isolation.kernel_abi < 3
    Dir.mktmpdir do |root|
      scratch = File.join(root, 'stage')
      secret = File.join(root, 'private')
      Dir.mkdir(scratch)
      File.write(secret, 'test')
      pid = fork do
        begin
          Isolation.drop_caps!(:updater)
          Isolation.apply_profile!(:updater, UpdateWorker.rules("app-stage #{SHA}", scratch, nil))
          File.write(File.join(scratch, 'new'), 'ok')
          File.read(File.join(UpdateJob::APP, 'Gemfile'))
          begin
            File.read(secret)
            exit! 1
          rescue Errno::EACCES
          end
          begin
            File.open(File.join(UpdateJob::APP, 'Gemfile'), File::WRONLY, &:close)
            exit! 1
          rescue Errno::EACCES
          end
          exit! 0
        rescue StandardError
          exit! 2
        end
      end
      assert Process.wait2(pid).last.success?
      assert_equal 'ok', File.read(File.join(scratch, 'new'))
    end
  end

  def test_worker_rechecks_failed_workflow_before_downloading_any_source
    github = GithubUpdates.new
    github.stub(:tested?, ->(id) { assert_equal SHA, id; false }) do
      github.stub(:download, ->(*) { flunk 'unexpected download' }) do
        GithubUpdates.stub(:new, github) do
          assert_raises(GithubUpdates::Unavailable) { UpdateWorker.download(SHA, nil) }
        end
      end
    end
  end

  def test_successful_worker_can_prepare_but_cannot_publish
    Dir.mktmpdir do |root|
      Dir.mktmpdir('stage', root) do |work|
        files = UpdateFiles.new(root, staging: work)
        blobs = UpdateFiles::REQUIRED.to_h { |name| [name, name == '.ruby-version' ? RUBY_VERSION : name] }
        hashes = blobs.transform_values { |v| files.digest(v) }
        files.stage(SHA, hashes, proof:signed_proof(SHA,blobs)) { |name| blobs.fetch(name) }
        assert_nil files.pending
        assert_equal SHA, JSON.parse(File.read(File.join(work, 'manifest.json')))['sha']
        refute File.exist?(File.join(root, 'Gemfile'))
      end
    end
  end

  def test_offline_worker_publication_and_cleanup_with_real_processes
    require 'open3'
    Dir.mktmpdir do |app|
      FileUtils.mkdir_p(["#{app}/lib", "#{app}/bin"])
      %w[update_job update_worker update_files update_signature updates isolation].each do |name|
        FileUtils.cp("#{UpdateJob::APP}/lib/#{name}.rb", "#{app}/lib")
      end
      FileUtils.cp("#{UpdateJob::APP}/bin/update-job", "#{app}/bin")
      # Replace only network I/O in the disposable worker. Neither a server
      # nor an environment-controlled repository or URL is needed.
      File.open("#{app}/lib/updates.rb", 'a') do |file|
        file.write <<~'WORKER'
          class GithubUpdates
            def reference(*)
              ['main','f' * 40]
            end
            def tested_tree(id)
              abort if ENV['DATA'] || ENV['RUBYOPT'] || ENV['TEST_SECRET']
              if id == 'b' * 40
                @quota = {'remaining'=>0, 'limit'=>60, 'reset'=>1900000000, 'retry'=>1900000000, 'code'=>403}
                raise AccessError, 'Rate limited'
              end
              raise UpdateFiles::Invalid if id == 'a' * 40
              @data = UpdateFiles::REQUIRED.to_h { |name| [name, name == '.ruby-version' ? RUBY_VERSION : name] }
              files = UpdateFiles.new
              tree = @data.map do |path, text|
                {'path'=>path, 'sha'=>files.digest(text), 'size'=>text.size, 'mode'=>'100644', 'type'=>'blob'}
              end
              {'truncated'=>false, 'tree'=>tree}
            end
            def connect(_)
              yield nil
            end
            def request(_, path, _limit)
              @data.fetch(path.split('/app/').last)
            end
          end
        WORKER
      end
      code = <<~'SUPERVISOR'
        require_relative 'lib/update_job'
        require_relative 'lib/update_files'
        Isolation.start!
        abort unless UpdateJob.run("app-stage #{'a' * 40}") == 'unsafe'
        abort unless UpdateJob.run("app-stage #{'b' * 40}") == 'failed 0,60,1900000000,1900000000,403,-'
        abort unless Dir.glob('.ysnp-*').empty?
        sha = 'f' * 40
        state = []
        abort unless UpdateJob.run("app-stage #{sha} main") { |on| state << on } == 'ok'
        abort unless state == [Isolation.available?]
        abort unless UpdateFiles.new.verify_pending.first['sha'] == sha
        abort unless UpdateJob.run("app-stage #{sha} main") == 'unsafe'
      SUPERVISOR
      env = {'DATA'=>app, 'TEST_SECRET'=>'fixture', 'YSNP_LANDLOCK_MODE'=>'protected', 'YSNP_ALLOW_UNSIGNED_MAIN'=>'1'}
      _, stderr, process = Open3.capture3(env, RbConfig.ruby, '--disable=all', '-e', code, chdir: app)
      assert process.success?, stderr
    end
  end
end
