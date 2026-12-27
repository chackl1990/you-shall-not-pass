# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require 'open3'
require_relative '../lib/gem_paths'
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
          next if lock == 'invalid'
          GemMaintenance::Bundle.new([lock], "paths for #{lock}")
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

  def test_targeted_update_uses_active_lock_and_conservative_resolution
    with_bundle do
      active = @active
      @task.define_singleton_method(:versions) { |path| {'rack'=>path + '.lock' == active ? '1' : '2'} }
      calls = []
      @task.define_singleton_method(:command) do |path, *args, **opts|
        calls << args
        File.write("#{path}.lock", 'updated')
      end
      %w[--all unknown].each { |name| assert_raises(SystemExit) { @task.run(update: true, name: name) } }
      @task.run(update: true, name: 'rack')
      assert_equal [%w[update rack --conservative --jobs 1 --retry 0]], calls
      assert_equal 'locked', File.read(@active)
      assert_equal 'updated', File.read(@pending)
      assert_raises(SystemExit) { @task.run(update: true, name: 'rack') }
    end
  end

  def test_management_starts_without_bundler_and_children_have_their_own_paths
    Dir.mktmpdir do |dir|
      file = File.join(dir, 'paths')
      File.binwrite(file, GemPaths.capture)
      source = <<~'RUBY'
        require './lib/gem_paths'
        GemPaths.activate(ARGV.fetch(0))
        require './lib/app'
        require './lib/relay_process'
        require 'puma'
        require 'nio'
        optional = %w[csv.rb country_database.rb enrollment_qr.rb bcrypt.rb zip.rb nokogiri.rb dnsruby.rb]
        optional.each do |feature|
          abort "Unexpected startup load of #{feature}" if $LOADED_FEATURES.any? { |f| f.end_with?('/'+feature) }
        end
        abort unless CSV.parse('one,two') == [%w[one two]]
        abort unless Zip::File && BCrypt::Password && CountryDatabase && EnrollmentQR
        require 'dnsruby'
        require 'nokogiri'
        abort unless Nokogiri::XML('<root/>').root.name == 'root'
        abort 'Bundler loaded' if defined?(Bundler)
        %w[fiddle json].each do |name|
          flags = GemPaths.child(name).flat_map { |path| ['-I', path] }
          system(RbConfig.ruby, '--disable=all', *flags, "-r#{name}", '-e', 'exit', exception: true)
        end
      RUBY
      env = GemPaths.subprocess_env
      env['RUBYLIB'] = ENV['RUBYLIB'] unless ENV['YSNP_CONTAINER']
      output, status = Open3.capture2e(env, RbConfig.ruby, '--disable=all', '-e', source, file,
                                      chdir: File.expand_path('..', __dir__), unsetenv_others: true)
      assert status.success?, output
    end
  end

  def test_linux_nokogiri_packages_are_locked_for_both_deployment_architectures
    require 'bundler'
    lock = Bundler::LockfileParser.new(File.read(File.expand_path('../Gemfile.lock',__dir__)))
    packages = lock.specs.select { |spec| spec.name == 'nokogiri' }
    %w[aarch64-linux-gnu x86_64-linux-gnu].each do |platform|
      assert packages.any? { |spec| spec.platform.to_s == platform && spec.dependencies.none? { |dep| dep.name == 'mini_portile2' } }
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
      assert_equal 'paths for locked', File.read('gems/.runtime/load-paths')
      assert_equal 1, @kept.size
    end
  end

  def test_update_does_not_replace_or_prune_live_dependencies
    with_bundle do
      @task.run(update: true)
      assert_equal 'locked', File.read(@active)
      assert_equal 'updated', File.read(@pending)
      assert_equal 1, @kept.size
      assert_equal 'paths for locked', File.read('gems/.runtime/load-paths')
      @task.run
      assert_equal 'paths for updated', File.read('gems/.runtime/load-paths')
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
      assert_equal 'paths for locked', File.read('gems/.runtime/load-paths')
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
