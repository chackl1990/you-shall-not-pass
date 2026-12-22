# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative '../lib/gem_maintenance'
require 'rack/mock'

class MaintenanceTest < GateTest
  def setup
    super
    @admin = Store.save('users', 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    @manager = Store.save('users', 'username'=>'manager', 'enabled'=>true)
    Store.save('hosts', 'manager_ids'=>[@manager['id']])
    Gate.setup
  end

  def post(user, action, csrf: true, **options)
    token = Identity.issue('admin', Store.settings, user)
    params = options.transform_keys(&:to_s).merge('action'=>action)
    params['_csrf'] = 'a' * 64 if csrf
    Rack::MockRequest.new(App.new).post('https://gate.test/updates', params:params,
      'HTTP_X_GATE_SCOPE'=>'admin','HTTP_X_GATE_IP'=>'192.0.2.1',
      'HTTP_COOKIE'=>"__Host-s_#{Identity.digest('admin')[0,12]}=#{token}; __Host-csrf=#{'a'*64}")
  end

  def test_restart_is_supervised_scoped_and_exclusive
    Maintenance::ACTIONS.each do |action|
      assert_equal 403, post(@manager, action).status
      assert_equal 403, post(@admin, action, csrf:false).status
    end
    refute Maintenance.restarting?
    Maintenance.stub(:enabled?, true) do
      assert_equal 422, post(@admin, 'patch').status
      refute Updates.busy?
      Certificates.stub(:ordering?,true) { assert_equal 422, post(@admin, 'restart').status }
      assert_equal 303, post(@admin, 'restart').status
      assert Maintenance.restarting?
      refute Maintenance.due?
      assert_equal 422, post(@admin, 'restart').status
      Maintenance.instance_variable_set(:@deadline,0)
      assert Maintenance.due?
    end
  ensure
    Maintenance.instance_variable_set(:@deadline,nil)
    Updates.release
  end

  def test_restart_targets_and_admin_status
    request = lambda do |user, path|
      token = Identity.issue('admin', Store.settings, user)
      Rack::MockRequest.new(App.new).get("https://gate.test#{path}",
        'HTTP_X_GATE_SCOPE'=>'admin','HTTP_X_GATE_IP'=>'192.0.2.1',
        'HTTP_COOKIE'=>"__Host-s_#{Identity.digest('admin')[0,12]}=#{token}")
    end
    assert_equal 403, request.call(@manager, '/updates/status').status
    RuntimePatch.stub(:prepared?, ->(part) { part == 'nginx' }) do
      assert_equal ['nginx'], Maintenance.required
    end
    Maintenance.stub(:required, ['ruby']) do
      body = request.call(@admin, '/updates').body
      assert_match(/id="restart-dot"[^>]+>\s*<\/span>/, body)
      refute_match(/id="restart-dot"[^>]*hidden/, body)
      assert_match(/data-restart-required.*?value="restart_ruby"/m, body)
      assert_equal ['ruby'], JSON.parse(request.call(@admin, '/updates/status').body)['required']
    end
    Maintenance.stub(:enabled?, true) do
      Maintenance::TARGETS.each do |action, target|
        assert_equal 303, post(@admin, action).status
        assert_equal target, Maintenance.restart_target
        assert_equal target, JSON.parse(request.call(@admin, '/updates/status').body)['restarting']
        Maintenance.finished('Done')
        refute Updates.busy?
      end
    end
  ensure
    Maintenance.instance_variable_set(:@progress, nil)
    Maintenance.instance_variable_set(:@deadline, nil)
    Updates.release
  end

  def test_startup_restarts_only_ruby_after_a_successful_changed_bundle
    previous = ENV.delete('YSNP_DISABLE_GEM_UPDATE')
    Maintenance.stub(:enabled?, true) do
      Maintenance.stub(:gem_cache?, true) do
        Maintenance.stub(:required, []) do
          [[false, true], [true, false], [true, true]].each do |success, changed|
            Maintenance.stub(:update_gems, success) do
              Maintenance.stub(:gems_pending?, changed) do
                capture_io { Maintenance.automatic_gems(startup: true) }
              end
            end
            assert_equal success && changed, Maintenance.restarting?
            assert_equal success && changed, Updates.busy?
          end
          assert_equal 'ruby', Maintenance.restart_target
          Certificates.stub(:ordering?,true) { refute Maintenance.due? }
          assert Maintenance.due?
        end
      end
    end
  ensure
    ENV['YSNP_DISABLE_GEM_UPDATE'] = previous
    Maintenance.instance_variable_set(:@deadline,nil)
    Updates.release
  end

  def test_periodic_and_manual_gem_checks_never_install
    prev = ENV.delete('YSNP_DISABLE_GEM_UPDATE')
    modes = []
    Maintenance.stub(:enabled?, true) do
      Maintenance.stub(:gem_cache?, true) do
        Maintenance.stub(:gem_task, ->(mode) { modes << mode }) do
          Maintenance.automatic_gems
          Maintenance.submit({'action'=>'check_gems'}, @admin).value
          assert_equal %w[--check --check], modes
          refute Maintenance.restarting?
          refute Updates.busy?
        end
      end
    end
  ensure
    ENV['YSNP_DISABLE_GEM_UPDATE'] = prev
  end

  def test_manual_gem_updates_run_without_stopping_services
    signals = Queue.new
    Maintenance.stub(:enabled?, true) do
      Maintenance.stub(:gem_cache?, true) do
        Maintenance.stub(:update_gems, -> { signals << :running }) do
          task = Maintenance.submit({'action'=>'gems'}, @admin)
          task.value
          assert_equal :running, signals.pop(true)
          refute Maintenance.restarting?
          refute Updates.busy?
        end
      end
    end
  end

  def test_patch_requires_newer_official_patch_and_matching_digest
    sha = Digest::SHA256.hexdigest('source')
    newer = RUBY_VERSION.split('.').tap { |v| v[2] = v[2].to_i + 1 }.join('.')
    [RUBY_VERSION,'99.1.1','../ruby','1;shutdown'].each do |bad|
      assert_raises(ArgumentError) { RuntimePatch.new('ruby',bad,sha) }
    end
    assert_raises(ArgumentError) { RuntimePatch.new('other',newer,sha) }
    assert_raises(ArgumentError) { RuntimePatch.new('ruby',newer,'invalid') }
    patch = RuntimePatch.new('ruby',newer,sha)
    path = File.join(@tmp,'archive')
    File.write(path,'tampered')
    assert_raises(IOError) { patch.verify(path) }
    File.write(path,'source')
    patch.verify(path)
    RuntimePatch.stub(:nginx_version, '1.30.0') do
      assert_equal 'nginx 1.30.1', RuntimePatch.new('nginx','1.30.1',sha).label
    end
    Maintenance.stub(:enabled?, true) do
      RuntimePatch.stub(:new,patch) do
        patch.stub(:build, -> { raise IOError }) do
          capture_io do
            task = Maintenance.submit({'action'=>'patch','ack'=>'1'},@admin)
            task.value
          end
          assert_includes Maintenance.progress,'failed'
          refute Updates.busy?
          refute Maintenance.restarting?
        end
      end
    end
  ensure
    Maintenance.instance_variable_set(:@progress,nil)
  end

  def test_repair_keeps_both_lockfiles_and_does_not_prune_on_failed_repair
    Dir.chdir(@tmp) do
      home = File.expand_path('gems')
      dir = File.join(home,'.runtime')
      FileUtils.mkdir_p(dir)
      File.write('Gemfile', 'source')
      File.write('Gemfile.lock', 'checkout')
      File.write("#{dir}/Gemfile", 'source')
      File.write("#{dir}/Gemfile.lock", 'runtime')
      File.write("#{dir}/source", Digest::SHA256.hexdigest("source\0checkout"))
      task = GemMaintenance.new(home, [], '9')
      checkout = %w[faraday-2.16.0 json-3.3.1]
      runtime = %w[faraday-2.17.0 json-3.4.0]
      installed = false
      online = true
      kept = []
      attempted = []
      task.define_singleton_method(:usable?) do |path|
        File.read("#{path}.lock") == 'runtime' ? runtime : (checkout if installed)
      end
      task.define_singleton_method(:command) do |path, verb, *args, **opts|
        next false unless verb == 'install'
        attempted << path
        installed = online
      end
      task.define_singleton_method(:clean) { |keep| kept << keep; 0 }
      capture_io { task.run }
      assert_equal [File.expand_path('Gemfile')], attempted
      assert_equal [runtime | checkout], kept
      assert_equal 'checkout', File.read('Gemfile.lock')
      assert_equal 'runtime', File.read("#{dir}/Gemfile.lock")
      installed = online = false
      capture_io { task.run }
      assert_equal 1, kept.size
      assert_includes File.read("#{dir}/status"), 'Cleanup skipped'
    end
  end

  def test_cleanup_keeps_active_and_bundler_and_leaves_other_directories_alone
    home = File.join(@tmp, 'gems')
    specs = File.join(home,'specifications')
    FileUtils.mkdir_p(specs)
    names = %w[example-1 example-2 obsolete-1 bundler-9]
    names.each do |full|
      name, version = full.split('-')
      spec = Gem::Specification.new { |g| g.name = name; g.version = version }
      File.write(File.join(specs, "#{full}.gemspec"),spec.to_ruby)
      FileUtils.mkdir_p(File.join(home,'gems',full))
    end
    File.write(File.join(@tmp,'outside'),'safe')
    capture_io { assert_equal 2, GemMaintenance.new(home, [], '9').clean(['example-2']) }
    assert_equal %w[bundler-9.gemspec example-2.gemspec],Dir.children(specs).sort
    assert_equal 'safe',File.read(File.join(@tmp,'outside'))
  end
end
