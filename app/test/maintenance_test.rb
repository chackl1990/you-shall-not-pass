# frozen_string_literal: true

require_relative 'helper'
require_relative 'login_form_client'
require_relative '../lib/app'
require_relative '../lib/gem_maintenance'
require 'rack/mock'
require 'timeout'
require 'open3'

class MaintenanceTest < GateTest
  include LoginFormClient
  def setup
    super
    @admin = Store.save('users', 'password_hash'=>action_hash, 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    @manager = Store.save('users', 'username'=>'manager', 'enabled'=>true)
    Store.save('hosts', 'manager_ids'=>[@manager['id']])
    Gate.setup
  end

  def post(user, action, csrf: true, **options)
    token = Identity.issue('admin', Store.settings, user)
    params = options.transform_keys(&:to_s).merge('action'=>action)
    params['_csrf'] = 'a' * 64 if csrf
    params['_confirmation'] = action_proof(token, '/updates', action) if csrf && user == @admin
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

  def test_all_restarts_and_restore_are_blocked_by_active_certificate_work
    previous = HttpDiagnostics.instance_variable_get(:@latest)
    entered = Queue.new
    release = Queue.new
    wait = ->(_domain) { entered << true; release.pop; {outcome:'passed', message:'Done'} }
    Maintenance.stub(:enabled?, true) do
      HttpDiagnostics.stub(:external_test, wait) do
        thread = Thread.new { HttpDiagnostics.run('app.example.org', external:true) }
        Timeout.timeout(3) { entered.pop }
        begin
          assert Maintenance.certificate_busy?
          # A second operation may overlap and must not clear the first one's guard.
          CertificateActivity.work { assert Maintenance.certificate_busy? }
          Maintenance::TARGETS.each_key do |action|
            response = post(@admin, action)
            assert_equal 422, response.status
            assert_includes response.body, 'Wait for certificate tests and issuance to finish.'
            refute Updates.busy?
          end
          assert_raises(ArgumentError) { Maintenance.restore { flunk 'restore started' } }
          refute Maintenance.restarting?
        ensure
          release << true
          thread.value
        end
      end
      refute Maintenance.certificate_busy?
      Maintenance::TARGETS.each_key do |action|
        assert_equal 303, post(@admin, action).status
        assert_nil HttpDiagnostics.local(['app.example.org'])
        assert_nil HttpDiagnostics.run('app.example.org', external:true)
        assert_nil Certificates.run_worker { flunk 'worker started' }
        assert_raises(ArgumentError) { Certificates.issue('type'=>'self_signed', 'domains'=>['app.example.org']) }
        Maintenance.finished('Done')
      end
    end
  ensure
    HttpDiagnostics.instance_variable_set(:@latest, previous)
    Maintenance.instance_variable_set(:@deadline,nil)
    Updates.release
  end

  def test_local_test_keeps_restart_locked_until_the_proof_is_removed
    client = Struct.new(:open_timeout, :read_timeout).new
    client.define_singleton_method(:get) do |path, headers|
      token = path.delete_prefix(HttpChallenge::PREFIX)
      proof = HttpChallenge.lookup(headers.fetch('Host'), token)
      raise 'missing proof' unless proof
      Maintenance::TARGETS.each_key do |action|
        begin
          Maintenance.submit({'action'=>action}, {'admin'=>true})
          raise 'restart accepted during local test'
        rescue ArgumentError => error
          raise unless error.message.include?('certificate tests and issuance')
        end
      end
      Struct.new(:code, :body).new('200', proof)
    end
    Maintenance.stub(:enabled?, true) do
      Net::HTTP.stub(:new, client) do
        assert_equal({'app.example.org'=>'ok'}, HttpDiagnostics.local(['app.example.org']))
      end
      refute Maintenance.certificate_busy?
      refute Maintenance.restarting?
      refute Updates.busy?
    end
  end

  def test_restart_reservation_and_worker_activation_are_mutually_exclusive
    Maintenance.stub(:enabled?, true) do
      Certificates.stub(:run_pass, ->(_now) { true }) do
        Certificates.run_worker do
          assert Maintenance.certificate_busy?
          Maintenance::TARGETS.each_key do |action|
            assert_raises(ArgumentError) { Maintenance.submit({'action'=>action}, @admin) }
          end
        end
      end
      refute Maintenance.certificate_busy?
      assert_raises(IOError) do
        CertificateActivity.reserve_restart do
          assert_nil CertificateActivity.work { flunk 'work started during reservation' }
          raise IOError
        end
      end
      assert_equal :resumed, CertificateActivity.work { :resumed }
      assert_raises(IOError) { CertificateActivity.work { raise IOError } }
      refute Maintenance.certificate_busy?
    end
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
      assert_includes body, 'Prepare Angie update via APT'
      assert_includes body, 'RUBY_IMAGE=ruby:'
      refute_includes body, 'name="checksum"'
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

  def test_automatic_check_respects_disabled_and_pending_updates
    previous = ENV['YSNP_DISABLE_GEM_UPDATE']
    Maintenance.stub(:enabled?, true) do
      Maintenance.stub(:gem_cache?, true) do
        Maintenance.stub(:gem_task, ->(*) { flunk 'unexpected gem task' }) do
          ENV['YSNP_DISABLE_GEM_UPDATE'] = '1'
          Maintenance.automatic_gems
          ENV.delete('YSNP_DISABLE_GEM_UPDATE')
          Maintenance.stub(:required, ['ruby']) { Maintenance.automatic_gems }
        end
      end
    end
    refute Updates.busy?
    refute Maintenance.restarting?
  ensure
    ENV['YSNP_DISABLE_GEM_UPDATE'] = previous
  end

  def test_startup_periodic_and_manual_gem_checks_never_install
    prev = ENV.delete('YSNP_DISABLE_GEM_UPDATE')
    modes = []
    Maintenance.stub(:enabled?, true) do
      Maintenance.stub(:gem_cache?, true) do
        Maintenance.stub(:gem_task, ->(mode) { modes << mode }) do
          2.times { Maintenance.automatic_gems }
          Maintenance.submit({'action'=>'check_gems'}, @admin).value
          assert_equal %w[--check --check --check], modes
          refute Maintenance.restarting?
          refute Updates.busy?
        end
      end
    end
  ensure
    ENV['YSNP_DISABLE_GEM_UPDATE'] = prev
  end

  def test_sqlite_wait_allows_another_writer_to_commit
    ready = Queue.new
    writer = Thread.new do
      Store.db.transaction(mode: :immediate) do
        ready << true
        sleep 0.1
      end
    end
    Timeout.timeout(3) { ready.pop }
    assert Store.save('lists', 'name'=>'Second writer')['id']
  ensure
    writer&.value
  end

  def test_individual_gem_requires_an_available_installed_choice
    Maintenance.stub(:enabled?, true) do
      Maintenance.stub(:gem_cache?, true) do
        Maintenance.stub(:gem_changes, [['rack','1','2'], ['new',nil,'1']]) do
          Isolation.stub(:blocked?, false) do
            params = {'action'=>'gems'}
            ['--all', '', 'new', 'other', 'rack x', nil].each do |bad|
              assert_raises(ArgumentError) { Maintenance.submit(params.merge('gem_name'=>bad), @admin) }
            end
            Maintenance.stub(:update_gems, ->(name) { name }) do
              assert_equal 'rack', Maintenance.submit(params.merge('gem_name'=>'rack'), @admin).value
            end
          end
        end
      end
    end
  end

  def test_manual_gem_updates_run_without_stopping_services
    signals = Queue.new
    Maintenance.stub(:enabled?, true) do
      Maintenance.stub(:gem_cache?, true) do
        Maintenance.stub(:update_gems, -> { signals << :running }) do
          Isolation.stub(:blocked?, true) do
            assert_raises(ArgumentError) { Maintenance.submit({'action'=>'gems'}, @admin) }
          end
          task = Isolation.stub(:blocked?, false) { Maintenance.submit({'action'=>'gems'}, @admin) }
          task.value
          assert_equal :running, signals.pop(true)
          refute Maintenance.restarting?
          refute Updates.busy?
        end
      end
    end
  end

  def test_independent_runtime_checks_do_not_prepare_or_restart
    Maintenance.stub(:enabled?, true) do
      patch = RuntimePatch.new('ruby')
      RuntimePatch.stub(:new, patch) do
        params = {'action'=>'check_patch'}
        %w[nginx ruby].each do |component|
          patch.stub(:check, -> { raise RuntimePatch::Current }) do
            response = post(@admin, 'check_patch', component:component)
            assert_equal 303, response.status
            assert_equal "/updates?runtime=#{component}#runtime-#{component}", response['location']
            Timeout.timeout(3) { sleep 0.01 while Updates.busy? }
          end
          assert_equal :current, Maintenance.patch_status(component)
        end
        token = Identity.issue('admin', Store.settings, @admin)
        page = Rack::MockRequest.new(App.new).get('https://gate.test/updates',
          'HTTP_X_GATE_SCOPE'=>'admin','HTTP_X_GATE_IP'=>'192.0.2.1',
          'HTTP_COOKIE'=>"__Host-s_#{Identity.digest('admin')[0,12]}=#{token}").body
        assert_match(/Angie [^<]*<span [^>]+>✅ Up to date/, page)
        assert_match(/Ruby #{Regexp.escape(RUBY_VERSION)} <span [^>]+>✅ Up to date/, page)
        assert_equal 2, page.scan('✅ Up to date').size
        refute_includes page, 'Ruby · ✅ Up to date'
        assert_includes page, 'Force-Update'
        assert_equal 2, page.scan('value="check_patch"').size
        patch.stub(:check, -> { raise IOError }) do
          capture_io { Maintenance.submit(params.merge('component'=>'ruby'), @admin).value }
        end
        assert_equal :failed, Maintenance.patch_status('ruby')
        assert Maintenance.nginx_current?
        patch.stub(:check, true) do
          Maintenance.submit(params.merge('component'=>'nginx'), @admin).value
        end
        assert_equal :available, Maintenance.patch_status('nginx')
        refute Maintenance.nginx_current?
        refute Maintenance.restarting?
        refute Updates.busy?
      end
    end
  ensure
    Maintenance.instance_variable_set(:@progress, nil)
    Maintenance.instance_variable_get(:@patch_status).clear
  end

  def test_manual_runtime_patches_require_confirmation_and_use_fixed_sources
    params = {'action'=>'patch', 'ack'=>'1', 'component'=>'nginx'}
    RuntimePatch.stub(:nginx_version, '1.30.0') do
      patch = RuntimePatch.new
      Maintenance.stub(:enabled?, true) do
        [params.merge('component'=>'other'), params.merge('component'=>'ruby','force'=>'1'),
         params.merge('force'=>'1'), params.merge('version'=>'1.30.2'), params.merge('checksum'=>'x'),
         params.merge('ack'=>'0')].each do |bad|
          assert_raises(ArgumentError) { Maintenance.submit(bad, @admin) }
          refute Updates.busy?
        end
        RuntimePatch.stub(:new, patch) do
          [[RuntimePatch::Current, '✅ Up to date'], [IOError, 'failed'], [nil, 'Restart Angie']].each do |error, text|
            patch.stub(:build, -> { raise error if error }) do
              request = Maintenance.nginx_current? ? params.merge('force'=>'1') : params
              capture_io { Maintenance.submit(request, @admin).value }
            end
            assert_equal(error == RuntimePatch::Current, Maintenance.nginx_current?)
            if error == RuntimePatch::Current
              assert_nil Maintenance.progress
            else
              assert_includes Maintenance.progress, text
            end
            refute Updates.busy?
            refute Maintenance.restarting?
          end
        end
      end
    end
  ensure
    Maintenance.instance_variable_set(:@progress,nil)
  end

  def test_ruby_image_staging_never_restarts_automatically
    params = {'action'=>'patch','component'=>'ruby','ack'=>'1'}
    patch = RuntimePatch.new('ruby')
    Maintenance.stub(:enabled?, true) do
      RuntimePatch.stub(:new, patch) do
        patch.stub(:build, true) { Maintenance.submit(params, @admin).value }
        assert_includes Maintenance.progress, 'Restart Ruby'
        refute Maintenance.restarting?
        refute Updates.busy?
      end
    end
  ensure
    Maintenance.instance_variable_set(:@progress,nil)
  end

  def test_supervised_updates_only_send_fixed_actions_and_report_the_active_filter
    calls = []
    check = lambda do |command, &report|
      calls << command
      name = command.start_with?('gems-') ? :gems : :updater
      report.call(true)
      assert_equal true, Isolation.states[name]
      command == 'patch-ruby-check' ? 'current' : 'ok'
    end
    Supervisor.stub(:connected?, true) do
      Supervisor.stub(:request, check) do
        RuntimePatch.stub(:nginx_version, '1.30.0') do
          assert_raises(RuntimePatch::Current) { RuntimePatch.new('ruby').check }
          assert RuntimePatch.new('nginx').check
          assert RuntimePatch.new('ruby').build
          assert RuntimePatch.new('nginx', force: true).build
        end
        Maintenance.stub(:gem_status, 'ok') do
          assert Maintenance.check_gems
          assert Maintenance.update_gems
        end
      end
    end
    assert_equal %w[patch-ruby-check patch-nginx-check patch-ruby-build patch-nginx-force
                    gems-check gems-update], calls
    assert_nil Isolation.states[:updater]
    assert_nil Isolation.states[:gems]
  ensure
    Maintenance.instance_variable_set(:@progress, nil)
  end

  def test_supervisor_failure_never_falls_back_to_management_builds
    Supervisor.stub(:connected?, true) do
      Supervisor.stub(:request, ->(*) { raise IOError }) do
        patch = RuntimePatch.new('ruby')
        patch.stub(:prepare, ->(*) { flunk 'Management attempted a local build' }) do
          assert_raises(IOError) { patch.build }
          assert_raises(IOError) { patch.check }
        end
      end
    end
  end

  def test_offline_angie_package_selection_and_verification_failure
    script = File.read(File.expand_path('../bin/build-patch', __dir__))
    File.write(File.join(@tmp, 'keyring'), 'fixture')
    script = script.gsub('/etc/apt/keyrings/angie-signing.gpg', "#{@tmp}/keyring")
                   .gsub('/opt/ysnp/nginx/package-version', "#{@tmp}/active")
    # Keep real dpkg version ordering. Do not fetch indexes or packages.
    stubs = <<~'SH'
      dpkg-query() { echo '1.30.1-1~trixie'; }
      apt-cache() {
        case "$3" in
          angie:*) printf '%s\n' "$INDEX" ;;
          angie-module-headers-more:*) printf '%s\n' "${MODULES-$INDEX}" ;;
          *) return 1 ;;
        esac
      }
      apt-get() {
        case "$1" in
          update) grep -q 'signed-by=' angie.list && grep -q 'https://download.en.angie.software/angie/debian/13 trixie main' angie.list ;;
          download) echo "$2" >selected; return 10 ;;
          *) return 1 ;;
        esac
      }
    SH
    # POSIX sh does not support '-' in function names.
    multiple = ['1.28.7-1~trixie', '1.30.2-1~trixie', '1.32.0-1~trixie', '1.30.3-1~trixie']
    [[multiple, 'check', nil], [['1.30.1-1~trixie'], 'check', nil], [['1.32.0-1~trixie'], 'check', nil],
     [multiple, 'update', '1.30.3-1~trixie'], [['1.30.1-2~trixie'], 'update', '1.30.1-2~trixie'],
     [['1.30.1-1~trixie','1.32.0-1~trixie'], 'update', nil],
     [['1.30.1-1~trixie','1.30.0-1~trixie'], 'force', '1.30.1-1~trixie'],
     [['1.30.0-1~trixie'], 'force', nil],
     [['1.30.2-1~trixie'], 'update', nil, 'Version: 1.30.1-1~trixie']].each do |versions, mode, expected, modules|
      Dir.mktmpdir('apt-', @tmp) do |work|
        index = versions.map { |v| "Version: #{v}" }.join("\n")
        code = (stubs + script).gsub('apt-get', 'apt_get').gsub('apt-cache', 'apt_cache').gsub('dpkg-query', 'dpkg_query')
        status = system({'INDEX'=>index, 'MODULES'=>modules}, '/bin/sh', '-c', code, 'test', 'target', '1.30.1', mode, chdir: work)
        if mode == 'check'
          assert_equal versions == multiple, status
          assert_equal(versions == multiple ? 0 : (versions.first.start_with?('1.32.') ? 1 : 10), $?.exitstatus)
        else
          refute status
          assert_equal(expected || modules || mode == 'force' ? 1 : 10, $?.exitstatus)
        end
        if mode == 'check' && versions == multiple
          # Let real APT resolve the private paths without fetching any indexes.
          env = {'APT_CONFIG'=>File.join(work, 'apt.conf'), 'LC_ALL'=>'C'}
          uris, errors, result = Open3.capture3(env, 'apt-get', '--print-uris', 'update', chdir: work)
          assert result.success?, errors
          assert_empty errors
          assert_includes uris, '/dists/trixie/InRelease'
          assert uris.lines.all? { |line| line.start_with?("'https://download.en.angie.software/angie/debian/13/") }
          _, errors, result = Open3.capture3(env, 'apt-cache', 'policy', chdir: work)
          assert result.success?, errors
          assert_empty errors
        end
        if expected
          assert_equal "angie:#{`dpkg --print-architecture`.strip}=#{expected}", File.read(File.join(work, 'selected')).strip
        else
          refute File.exist?(File.join(work, 'selected'))
        end
      end
    end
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
        lock = File.read("#{path}.lock")
        names = lock == 'runtime' ? runtime : (checkout if installed)
        GemMaintenance::Bundle.new(names, lock) if names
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
      assert_equal 'runtime', File.read("#{dir}/load-paths")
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
