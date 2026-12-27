# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require 'rack/mock'
require_relative 'signature_fixture'

class UpdatesTest < GateTest
  include SignatureFixture
  SHA = 'b' * 40
  TREE = 'c' * 40
  APP = 'd' * 40

  def test_automatic_checks_both_runtimes_without_installation
    calls = []
    factory = lambda do |part|
      Object.new.tap do |patch|
        patch.define_singleton_method(:check) do
          calls << part
          raise 'offline' if part == 'ruby'
          raise RuntimePatch::Current
        end
      end
    end
    Maintenance.stub(:enabled?, true) do
      RuntimePatch.stub(:new, factory) do
        Updates.stub(:perform, ->(*) { calls << 'app' }) { Updates.automatic }
      end
    end
    assert_equal %w[app ruby nginx], calls
    assert_equal :failed, Maintenance.patch_status('ruby')
    assert_equal :current, Maintenance.patch_status('nginx')
    refute Updates.busy?
  ensure
    Maintenance.instance_variable_get(:@patch_status).clear
  end

  def setup
    super
    @root = File.join(@tmp, 'app')
    Dir.mkdir(@root)
    @files = UpdateFiles.new(@root)
    @body = UpdateFiles::REQUIRED.to_h { |path| [path, path == '.ruby-version' ? RUBY_VERSION : "new #{path}"] }
    @manifest = @body.transform_values { |bytes| @files.digest(bytes) }
    @entries = @manifest.map { |path, sha| {'path'=>path,'type'=>'blob','mode'=>'100644','sha'=>sha,'size'=>@body[path].bytesize} }
    @tree = {'tree'=>@entries, 'truncated'=>false}
    @github = GithubUpdates.new
    proof = @proof = signed_proof(SHA,@body)
    @github.define_singleton_method(:signature) do |sha, manifest, main: false|
      UpdateSignature.verify(proof, sha, manifest.keys)
      proof
    end
    @api = {
      'releases/latest'=>{'tag_name'=>'v1'},
      'releases/tags/v2'=>{'tag_name'=>'v2'},
      'releases?per_page=100'=>[
        {'tag_name'=>'v4','prerelease'=>true,'draft'=>true,'published_at'=>'2026-03-01T00:00:00Z'},
        {'tag_name'=>'v3','prerelease'=>true,'published_at'=>'2026-02-01T00:00:00Z'},
        {'tag_name'=>'v2','prerelease'=>true,'published_at'=>'2026-01-01T00:00:00Z'}],
      "git/commits/#{SHA}"=>{'tree'=>{'sha'=>TREE}},
      "git/trees/#{TREE}?recursive=1"=>{'truncated'=>false, 'tree'=>[
        {'path'=>'app','type'=>'tree','sha'=>APP}, {'path'=>'README.md','type'=>'blob'},
        *@entries.map { |entry| entry.merge('path'=>"app/#{entry['path']}") }
      ]}
    }
    %w[tags/v1 tags/v2 tags/v3 heads/main].each do |ref|
      @api["git/ref/#{ref}"] = {'object'=>{'type'=>'commit','sha'=>SHA}}
    end
    @step = {'name'=>'Run Ruby tests', 'conclusion'=>'success'}
    @job = {'name'=>'rubytest','head_sha'=>SHA,'steps'=>[@step],'conclusion'=>'success'}
    @run = {'id'=>7, 'head_branch'=>'main','head_sha'=>SHA,'head_repository'=>{'full_name'=>GithubUpdates::REPO},
            'event'=>'push', 'path'=>'.github/workflows/rubytest.yml','status'=>'completed','conclusion'=>'success'}
    @runs = [@run]
    @api["actions/workflows/rubytest.yml/runs?branch=main&event=push&head_sha=#{SHA}&per_page=1"] = {'workflow_runs'=>@runs}
    @api['actions/runs/7/jobs?filter=latest'] = {'jobs'=>[@job]}
    @fixture = ->(path) { @api.fetch(path) }
  end

  def github_http(host, status, headers = {}, &inspect_request)
    response = Net::HTTPResponse::CODE_TO_OBJ.fetch(status).new('1.1',status,'test')
    headers.each { |k,v| response[k] = v }
    response.define_singleton_method(:read_body) { |&block| block.call('{}') }
    http = Net::HTTP.new(host,443,nil)
    http.define_singleton_method(:request) do |req, &block|
      inspect_request&.call(req)
      block.call(response)
    end
    http
  end

  def test_optional_secret_is_bounded_and_never_used_for_raw_downloads
    Dir.mktmpdir do |dir|
      path = File.join(dir,'token')
      @github.stub(:token_path,path) { assert_nil @github.token }
      File.write(path,"github_pat_test\n",perm:0o600)
      client = GithubUpdates.new
      client.stub(:token_path,path) { assert_equal 'github_pat_test', client.token }
      ["invalid\nheader", 'a' * 513, ''].each do |bad|
        File.write(path,bad)
        client = GithubUpdates.new
        client.stub(:token_path,path) do
          assert_raises(GithubUpdates::AccessError) { client.token }
        end
      end
      client = GithubUpdates.new
      raw = github_http('raw.githubusercontent.com','403') { |req| refute req['Authorization'] }
      client.stub(:connect, ->(_host,&block) { block.call(raw) }) do
        error = assert_raises(GithubUpdates::AccessError) { client.signature(SHA, @manifest) }
        assert_includes error.message, 'file download (HTTP 403)'
      end
    end
  end

  def test_token_is_only_sent_to_api_and_quota_does_not_contain_it
    github = GithubUpdates.new
    github.stub(:token,'github_pat_example') do
      api = github_http('api.github.com','200', 'x-ratelimit-remaining'=>'37',
                        'x-ratelimit-limit'=>'60','x-ratelimit-reset'=>'1900000000') do |req|
        assert_equal 'Bearer github_pat_example', req['Authorization']
      end
      assert_equal '{}', github.request(api, '/repos/example', 100)
      raw = github_http('raw.githubusercontent.com','200') { |req| refute req['Authorization'] }
      github.request(raw,'/app/file',100)
      assert_equal '37,60,1900000000,-,-,-', github.report
      assert_equal 'ok', @github.worker_result("ok #{github.report}")
      assert_equal github.quota, @github.quota
      assert_raises(IOError) { @github.worker_result('failed arbitrary text') }
    end
  end

  def test_api_denial_and_limit_are_distinct_and_cooldown_skips_network
    now = Time.now.to_i
    api = 'api.github.com'
    denied = github_http(api,'403')
    @github.stub(:token,nil) do
      error = assert_raises(GithubUpdates::AccessError) { @github.request(denied,'/',100) }
      assert_includes error.message, 'Access denied'
      refute @github.quota['retry']
      limited = github_http(api,'403', 'x-ratelimit-remaining'=>'0', 'x-ratelimit-reset'=>(now+300).to_s)
      error = assert_raises(GithubUpdates::AccessError) { @github.request(limited,'/',100) }
      assert_includes error.message, 'HTTP 403'
      assert_equal now+300, @github.quota['retry']
      assert_raises(GithubUpdates::AccessError) { @github.request(github_http(api,'200') { flunk },'/',100) }
    end
    client = GithubUpdates.new
    client.stub(:token,nil) do
      busy = github_http(api,'429','retry-after'=>'90')
      assert_raises(GithubUpdates::AccessError) { client.request(busy,'/',100) }
      assert_operator client.quota['retry'], :>=, now+90
      error = assert_raises(GithubUpdates::AccessError) { @github.worker_result("failed #{client.report}") }
      assert_includes error.message, 'HTTP 429'
    end
    @github.stub(:resolve, ->(*) { raise GithubUpdates::AccessError, 'Rate limited' }) do
      Updates.perform(Updates.state, github:@github, files:@files)
    end
    @github.stub(:resolve, ->(*) { flunk }) do
      row = Updates.perform(Updates.state, github:@github, files:@files)
      assert_includes row['error'], 'paused'
      assert_equal client.quota, row['github']
    end
  ensure
    Updates.instance_variable_set(:@cooldown,nil)
  end

  def test_only_immutable_tree_is_cached_and_truncation_fails_closed
    Updates.instance_variable_set(:@tree_cache,nil)
    calls = []
    @github.stub(:api, ->(path) { calls << path; @fixture.call(path) }) do
      row = Updates.perform({'source'=>'main'}, github:@github, files:@files)
      assert_equal SHA, row['sha']
      assert_equal 5, calls.size
      calls.clear
      row = Updates.perform(row, github:@github, files:@files)
      assert_equal SHA, row['sha']
      assert_equal 3, calls.size
      assert_equal 'git/ref/heads/main', calls.first
      @run['conclusion'] = 'failure'
      refute Updates.perform(row, github:@github, files:@files)['available']
      @run['conclusion'] = 'success'
      @github.tree_cache = nil
      @api["git/trees/#{TREE}?recursive=1"]['truncated'] = true
      assert_raises(UpdateFiles::Invalid) { @github.tested_tree(SHA) }
    end
  ensure
    Updates.instance_variable_set(:@tree_cache,nil)
  end

  def test_ruby_patch_compatibility
    major, minor, patch = RUBY_VERSION.split('.').map(&:to_i)
    assert @files.compatible_ruby?(RUBY_VERSION)
    assert @files.compatible_ruby?("#{major}.#{minor}.0")
    refute @files.compatible_ruby?("#{major}.#{minor}.#{patch + 1}")
    refute @files.compatible_ruby?("#{major}.#{minor + 1}.0")
    refute @files.compatible_ruby?('trixie')
  end

  def test_sources_and_annotated_tag
    @api['git/ref/tags/v1'] = {'object'=>{'type'=>'tag','sha'=>TREE}}
    @api["git/tags/#{TREE}"] = {'object'=>{'type'=>'commit','sha'=>SHA}}
    @github.stub(:api,@fixture) do
      %w[latest custom preview].zip(%w[v1 v2 v3]).each do |source, expected|
        assert_equal [expected, SHA, @tree], @github.resolve(source,'v2')
      end
      @api['releases/tags/v2']['draft'] = true
      assert_raises(GithubUpdates::Unavailable) { @github.resolve('custom','v2') }
    end
  end

  def test_every_source_requires_successful_rubytest_for_exact_commit
    @github.stub(:api,@fixture) do
      assert_equal ['main',SHA,@tree], @github.resolve('main',nil)
      @run['conclusion'] = 'failure'
      %w[main latest custom preview].each do |source|
        assert_raises(GithubUpdates::Unavailable) { @github.resolve(source,'v2') }
      end
      @run['conclusion'] = 'success'
      [[@run,'head_sha',TREE],[@run,'event','workflow_dispatch'],[@run,'status','in_progress'],
       [@run,'path','.github/workflows/dockerbuild.yml'],[@run,'head_branch','develop'],
       [@job,'name','publish'],[@job,'head_sha',TREE],[@job,'conclusion','skipped'],
       [@step,'name','Other tests'],[@step,'conclusion','skipped'],
       [@run['head_repository'],'full_name','fork/untrusted']].each do |row,key,value|
        original = row[key]
        row[key] = value
        refute @github.tested?(SHA), key
        row[key] = original
      end
      @runs.clear
      refute @github.tested?(SHA)
    end
  end

  def test_check_does_not_install_and_changed_target_needs_confirmation
    @github.stub(:api,@fixture) do
      row = Updates.perform(Updates.state, github:@github, files:@files)
      assert row['available']
      assert_equal SHA, row['sha']
      assert_nil @files.pending
      row = Updates.perform(row.merge('sha'=>TREE), stage:true, github:@github, files:@files)
      refute row['available']
      assert_includes row['error'], 'target changed'
      assert_nil @files.pending
    end
  end

  def test_stage_verify_and_activate_only_app_files
    FileUtils.mkdir_p(["#{@root}/gems","#{@root}/lib"])
    File.write("#{@root}/gems/keep",'keep')
    File.write("#{@root}/lib/portal_templates.rb",'old')
    File.write("#{@root}/Gemfile",'old')
    @files.stage(SHA, @manifest, proof:@proof) { |path| @body.fetch(path) }
    assert_equal 'old', File.read("#{@root}/Gemfile")
    assert_equal SHA, @files.pending['sha']
    File.write("#{@root}/.ysnp-next/Gemfile",'tampered')
    UpdateFiles.stub(:new, @files) do
      Maintenance.stub(:enabled?, true) do
        assert_raises(ArgumentError) { Maintenance.submit({'action'=>'restart_ruby'}, {'admin'=>true}) }
        refute Maintenance.restarting?
        refute Updates.busy?
      end
    end
    assert_raises(UpdateFiles::Invalid) { @files.activate }
    assert_equal 'old', File.read("#{@root}/Gemfile")
    File.write("#{@root}/.ysnp-next/Gemfile",@body['Gemfile'])
    @files.activate
    assert @files.current?(@manifest)
    assert_equal SHA, @files.installed['sha']
    assert_nil @files.pending
    assert_equal 'keep', File.read("#{@root}/gems/keep")
    refute File.exist?("#{@root}/lib/portal_templates.rb")
    @files.activate
    assert_equal @body['Gemfile'], File.read("#{@root}/Gemfile")
  end

  def test_supervised_download_sends_only_current_pinned_commit
    calls = []
    stage = lambda do |command, &report|
      calls << command
      report.call(true)
      assert_equal true, Isolation.states[:updater]
      'ok'
    end
    row = Updates.state.merge('sha'=>SHA)
    Supervisor.stub(:connected?, true) do
      Supervisor.stub(:request, stage) do
        @github.stub(:api, @fixture) do
          @github.stub(:download, ->(*) { flunk 'Management attempted a download' }) do
            result = Updates.perform(row, stage: true, github: @github, files: @files)
            assert result['available']
            assert_nil result['error']
            result = Updates.perform(row.merge('sha'=>TREE), stage: true, github: @github, files: @files)
            assert_includes result['error'], 'target changed'
          end
        end
      end
    end
    assert_equal ["app-stage #{SHA} release"], calls
    assert_nil Isolation.states[:updater]
    assert_nil @files.pending
  end

  def test_no_partial_download_or_unsafe_paths
    ['../data/key','/app/bin/start','lib/../gems/oops','gems/test','lib/portal_templates.rb'].each do |name|
      assert_raises(UpdateFiles::Invalid) { @files.validate(@manifest.merge(name=>SHA)) }
    end
    assert_raises(UpdateFiles::Invalid) { @files.manifest(@tree.merge('truncated'=>true)) }
    @entries[0]['mode'] = '120000'
    assert_raises(UpdateFiles::Invalid) { @files.manifest(@tree) }
    assert_raises(UpdateFiles::Invalid) { @files.stage(SHA,@manifest, proof:@proof) { 'corrupt' } }
    assert_raises(IOError) { @files.stage(SHA,@manifest, proof:@proof) { |p| raise IOError if p == 'lib/app.rb'; @body.fetch(p) } }
    assert_empty Dir.children(@root)
    File.symlink(@tmp, "#{@root}/lib")
    assert_raises(UpdateFiles::Invalid) { @files.stage(SHA,@manifest, proof:@proof) { |p| @body.fetch(p) } }
    assert_nil @files.pending
  end

  def test_update_schedule_is_persistent_and_wakes_without_running_a_second_check
    admin = {'admin'=>true, 'username'=>'operator'}
    form = {'action'=>'check', 'source'=>'latest'}
    assert_equal 6, Updates.interval_hours
    assert_equal 6, Updates.interval_hours({'interval_hours'=>0})
    %w[0 -1 1.5 169 abc].each do |bad|
      assert_raises(ArgumentError) { Updates.submit(form.merge('interval_hours'=>bad), admin) }
      refute Updates.busy?
    end
    Updates::RESCHEDULE.clear
    Updates.stub(:check_sources, ->(*) {}) do
      Updates.submit(form.merge('interval_hours'=>'12'), admin).value
      Updates.submit(form, admin).value
    end
    assert_equal 12, Updates.state['interval_hours']
    assert_equal 1, Updates::RESCHEDULE.size
    waits = []
    Updates::RESCHEDULE.stub(:pop, ->(timeout:) { waits << timeout; waits.size == 1 }) do
      Updates.wait_for_check
    end
    assert_equal [43_200, 43_200], waits
  ensure
    Updates::RESCHEDULE.clear
  end

  def test_background_check_and_single_download
    user = {'admin'=>true, 'username'=>'operator'}
    @github.stub(:api,@fixture) do
      GithubUpdates.stub(:new,@github) do
        UpdateFiles.stub(:new,@files) do
          Updates.submit({'action'=>'check','source'=>'custom','tag'=>'v2'},user).value
          assert_equal SHA, Updates.state['sha']
          assert_equal 'custom', Updates.state['source']
          paths = []
          fetch = lambda do |_http, path, _limit|
            prefix = "/#{GithubUpdates::REPO}/#{SHA}/app/"
            assert path.start_with?(prefix)
            paths << path.delete_prefix(prefix)
            @body.fetch(paths.last)
          end
          offline = ->(host, &block) { assert_equal 'raw.githubusercontent.com', host; block.call(nil) }
          @github.stub(:connect,offline) do
            @github.stub(:request,fetch) do
              Updates.submit({'action'=>'stage','sha'=>SHA},user).value
            end
          end
          assert_equal @body.keys.sort, paths.sort
          assert_equal SHA, @files.pending['sha']
          assert_raises(ArgumentError) { Updates.submit({'action'=>'stage','sha'=>SHA},user) }
          refute Updates.busy?
          @files.activate
          Updates.automatic
          refute Updates.state['available']
          assert_equal SHA, Updates.running
        end
      end
    end
  end

  def test_only_admin_with_csrf_can_change_source
    Gate.setup
    admin = Store.save('users', 'username'=>'owner','enabled'=>true,'admin'=>true)
    manager = Store.save('users', 'username'=>'manager','enabled'=>true)
    Store.save('hosts','manager_ids'=>[manager['id']])
    app = Rack::MockRequest.new(App.new)
    request = lambda do |actor, method, params|
      token = Identity.issue('admin', Store.settings, actor)
      app.request(method,'https://gate.test/updates','HTTP_X_GATE_SCOPE'=>'admin','HTTP_X_GATE_IP'=>'192.0.2.1',
                  'HTTP_COOKIE'=>"__Host-s_#{Identity.digest('admin')[0,12]}=#{token}; __Host-csrf=#{'a'*64}",params:params)
    end
    assert_equal 403, request.call(manager,'GET',{}).status
    assert_equal 403, request.call(admin,'POST',{}).status
    form = {'_csrf'=>'a'*64, 'action'=>'check', 'source'=>'custom', 'tag'=>'../../x'}
    assert_equal 403, request.call(manager,'POST',form).status
    assert_equal 422, request.call(admin,'POST',form).status
    assert_equal 'latest', Updates.state['source']
    Store.save('updates', Updates.state.merge('github'=>{'remaining'=>0,'limit'=>60,'reset'=>1900000000,'retry'=>1900000010}))
    page = request.call(admin,'GET',{}).body
    assert_includes page, '0 of 60 requests remaining'
    assert_includes page, 'Retry after'
    assert_includes page, 'data-time="1900000010"'
    assert_includes page, 'docker compose restart gate'
    assert_match(/name="interval_hours"[^>]+value="6"/, page)
    assert_includes page, 'Automatic checks only list available changes.'
    refute_includes page, 'A prepared app update was set aside.'
    Dir.mkdir(File.join(@root, '.ysnp-skipped-test'))
    UpdateFiles.stub(:new, @files) do
      assert_includes request.call(admin,'GET',{}).body, 'A prepared app update was set aside.'
      assert_equal 403, request.call(manager,'GET',{}).status
    end
  end
end
