# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/gem_maintenance'

class GemMaintenanceTest < Minitest::Test
  def with_bundle
    Dir.mktmpdir do |tmp|
      Dir.chdir(tmp) do
        home = File.expand_path('gems')
        FileUtils.mkdir_p(home)
        File.write('Gemfile', 'source')
        File.write('Gemfile.lock', 'locked')
        @active = File.join(home, '.runtime', 'Gemfile.lock')
        @pending = File.join(home, '.runtime', 'pending.lock')
        @task = GemMaintenance.new(home, [], '9')
        @kept = kept = []
        @task.define_singleton_method(:clean) { |specs| kept << specs; 0 }
        @task.define_singleton_method(:usable?) do |path|
          lock = File.read("#{path}.lock")
          [lock] unless lock == 'invalid'
        end
        @task.define_singleton_method(:command) do |path, verb, *args, **opts|
          raise "Unexpected command: #{verb}" unless verb == 'update'
          File.write("#{path}.lock", 'updated')
        end
        capture_io { @task.run }
        assert_equal [['locked']], @kept
        capture_io { yield }
      end
    end
  end

  def test_read_versions_from_real_bundle_lock
    versions = GemMaintenance.new(Dir.tmpdir, [], '').versions(File.expand_path('../Gemfile', __dir__))
    assert_match(/\A\d+\.\d+/, versions.fetch('puma'))
  end

  def test_read_only_check_resolves_a_copy_and_never_stages_gems
    with_bundle do
      @task.define_singleton_method(:versions) do |path|
        {'example'=> File.read("#{path}.lock") == 'locked' ? '1' : '2'}
      end
      @task.define_singleton_method(:command) do |path, *args, **opts|
        raise 'Unexpected installer' unless args == %w[lock --update]
        File.write("#{path}.lock", 'updated')
      end
      @task.run(check: true)
      assert_equal [['example','1','2']], JSON.parse(File.read('gems/.runtime/available.json'))
      refute File.exist?(@pending)
      assert_equal 'locked', File.read(@active)
      assert_equal 1, @kept.size
    end
  end

  def test_update_does_not_replace_or_prune_live_dependencies
    with_bundle do
      @task.run(update: true)
      assert_equal 'locked', File.read(@active)
      assert_equal 'updated', File.read(@pending)
      assert_equal 1, @kept.size
      @task.run
      refute File.exist?(@pending)
      assert_equal 'updated', File.read(@active)
      assert_equal %w[updated locked], @kept.last
      @task.run(update: true)
      refute File.exist?(@pending), 'No restart for an unchanged lock'
    end
  end

  def test_failed_checks_preserve_previous_lock_and_valid_pending_update
    with_bundle do
      @task.run(update: true)
      @task.define_singleton_method(:command) { |*| false }
      refute assert_raises(SystemExit) { @task.run(update: true) }.success?
      assert_equal 'updated', File.read(@pending)
      assert_equal 'locked', File.read(@active)
      File.write(@pending, 'invalid')
      @task.run
      refute File.exist?(@pending)
      assert_equal 'locked', File.read(@active)
    end
  end

  def test_app_change_invalidates_staged_dependencies_only_at_boot
    with_bundle do
      @task.run(update: true)
      File.write('Gemfile.lock', 'new-source')
      assert_raises(SystemExit) { @task.run(update: true) }
      assert_equal 'locked', File.read(@active)
      @task.run
      refute File.exist?(@pending)
      assert_equal 'new-source', File.read(@active)
    end
  end
end
