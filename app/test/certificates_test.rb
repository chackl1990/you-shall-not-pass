# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require 'rack/mock'

class CertificatesTest < GateTest
  def test_migrate_old_links_to_named_directories_and_preserve_keypairs
    row = Certificates.issue('type'=>'self_signed', 'domains'=>['*.example.org'])
    id = row['id']
    pairs = [nil, 0, id].to_h do |number|
      label = number.nil? ? 'management' : number.to_s
      files = Certificates.paths(number)
      data = files.map { |path| File.binread(path) }
      relative = ".versions/#{label}/#{'a' * 32}"
      archive = File.join(Certificates.directory, relative)
      FileUtils.mkdir_p(File.dirname(archive))
      File.rename(File.dirname(files.first), archive)
      File.symlink(relative, File.join(Certificates.directory, label))
      [number, data]
    end
    assert Certificates.setup
    assert File.symlink?(File.join(Certificates.directory, id.to_s))
    Certificates.finish_migration
    refute Certificates.setup
    assert_equal 'wildcard.example.org--' + id.to_s, File.basename(Certificates.pair_directory(id))
    assert_empty Dir.children(Certificates.directory).select { |name| File.symlink?(File.join(Certificates.directory, name)) }
    pairs.each { |number, data| assert_equal data, Certificates.paths(number).map { |file| File.binread(file) } }
    same = Certificates.issue('name'=>'../../*.example.org', 'type'=>'self_signed', 'domains'=>['*.example.org'])
    assert_equal Certificates.live_directory, File.dirname(Certificates.pair_directory(same['id']))
    refute_equal Certificates.paths(id), Certificates.paths(same['id'])
  end

  def test_moves_only_named_pairs_into_the_live_tree_and_keeps_account_data_private
    row = Certificates.issue('type'=>'internal', 'domains'=>['test.example.org'])
    ids = [nil, 0, row['id']]
    data = ids.map { |id| Certificates.paths(id).map { |file| File.binread(file) } }
    ids.each do |id|
      path = Certificates.pair_directory(id)
      File.rename(path, File.join(Certificates.directory, File.basename(path)))
    end
    File.write(File.join(Certificates.directory, 'account-test.json'), 'private')
    assert Certificates.setup
    refute Certificates.setup
    assert_equal data, ids.map { |id| Certificates.paths(id).map { |file| File.binread(file) } }
    assert_equal ['fallback', 'management', "test.example.org--#{row['id']}"], Dir.children(Certificates.live_directory).sort
    %w[account-test.json ca.json].each { |name| assert File.file?(File.join(Certificates.directory, name)) }
  end

  def test_unrelated_data_is_never_migrated_with_a_pair
    previous = File.join(Certificates.directory, 'management')
    File.rename(Certificates.pair_directory(nil), previous)
    File.write(File.join(previous, 'secret'), 'private')
    assert_raises(RuntimeError) { Certificates.setup }
    refute File.exist?(Certificates.pair_directory(nil))
  end

  def test_automatic_selection_requires_coverage_and_prefers_wildcard
    exact = Certificates.issue('type'=>'self_signed','domains'=>%w[one.example.org example.org])
    wildcard = Certificates.issue('type'=>'self_signed','domains'=>['*.example.org'])
    assert_equal wildcard['id'], Certificates.preferred(['ONE.example.org/sub'])
    assert_equal wildcard['id'], Certificates.preferred(%w[one.example.org two.example.org])
    assert_equal exact['id'], Certificates.preferred(%w[example.org one.example.org])
    assert_nil Certificates.preferred(['deep.one.example.org'])
    assert_nil Certificates.preferred([])
  end

  def test_paused_orders_survive_restart_and_resume_once_without_leaking_credentials
    options = {'type'=>'acme', 'email'=>'admin@example.org', 'terms'=>true}
    refute Certificates.requests_enabled?
    dns = Certificates.issue(options.merge('domains'=>'*.example.org', 'dns_provider'=>'cloudflare',
                                           'dns_credentials'=>{'api_token'=>'never-print-me'}))
    http = Certificates.issue(options.merge('domains'=>'www.example.org', 'staging'=>true))
    Store.setup(@tmp)
    Certificates.setup
    refute Certificates.requests_enabled?
    calls = []
    Certificates.stub(:order, ->(row) { calls << row['id']; raise 'never-print-me' }) do
      2.times { Certificates.tick }
      assert_empty calls
      assert_equal 2, Certificates.request_log.size
      assert_match(/DNS-01 .*cloudflare.*Request skipped.*switched off/, Certificates.request_log.last['message'])
      assert Store.get('certificates', dns['id'])['deferred']
      Certificates::WAKE.clear
      Certificates.set_requests(true)
      assert Certificates::WAKE.pop(true)
      2.times { Certificates.tick }
      assert_equal [dns['id'], http['id']], calls
      refute Store.get('certificates', dns['id'])['deferred']
      refute_includes JSON.generate(Certificates.request_log), 'never-print-me'
    end
  end

  def test_statuses_follow_commits_and_never_publish_rolled_back_changes
    row = Store.save('certificates', 'status'=>'pending')
    id = row['id']
    assert_equal 'pending', Certificates.statuses[id]
    Store.db.transaction(rollback: :always) do
      Store.save('certificates', row.merge('deferred'=>true))
      assert_equal 'Queued', Certificates.statuses[id]
    end
    assert_equal 'pending', Certificates.statuses[id]
    Store.save('certificates', row.merge('status'=>'issued'))
    assert_equal 'issued', Certificates.statuses[id]
    Store.delete('certificates', id)
    refute Certificates.statuses.key?(id)
  end

  def test_dns_timeout_changes_apply_to_an_active_wait
    row = Store.save('certificates', 'type'=>'acme','dns_provider'=>'cloudflare','propagation'=>60,'status'=>'pending')
    assert_equal 'pending', Certificates.statuses[row['id']]
    worker = Thread.new { Certificates.send(:wait_for_dns, row, 60) }
    100.times do
      break if Certificates.display_status(row) == 'Waiting for DNS Timeout'
      sleep 0.01
    end
    assert_equal 'Waiting for DNS Timeout', Certificates.display_status(row)
    assert_equal 'Waiting for DNS Timeout', Certificates.statuses[row['id']]
    assert_raises(ArgumentError) { Certificates.change_timeout(row['id'], '901') }
    Certificates.change_timeout(row['id'], '0')
    assert worker.join(1)
    worker.value
    assert_equal 'pending', Certificates.display_status(row)
    assert_equal 'pending', Certificates.statuses[row['id']]
    assert_equal 0, Store.get('certificates', row['id'])['propagation']
  ensure
    worker&.kill
  end

  def test_dns_log_shows_cleanup_but_never_txt_contents
    row = {'id'=>5, 'dns_provider'=>'cloudflare', 'domains'=>['*.example.org']}
    challenge = Struct.new(:record_content, :record_name, :status).new('do-not-print', '_acme-challenge', 'valid')
    def challenge.request_validation = true
    auth = Struct.new(:domain, :dns).new('example.org', challenge)
    provider = Minitest::Mock.new
    provider.expect(:create_txt, 3, ['_acme-challenge.example.org', 'do-not-print'])
    provider.expect(:delete_txt, true, [3])
    output, = capture_io { Certificates.send(:dns_challenge, auth, provider, 0, row) }
    provider.verify
    assert_includes output, 'TXT record removed'
    assert_includes output, '_acme-challenge.example.org'
    refute_includes output, 'do-not-print'
    refute_includes JSON.generate(Certificates.request_log), 'do-not-print'
    capture_io { 101.times { |i| Certificates.send(:request_event, row, "event #{i}") } }
    assert_empty Store.all('certificate_events')
    assert_equal 100, Certificates.request_log.size
    assert_includes Certificates.request_log.last['message'], 'event 1'
  end

  def test_paused_renewal_keeps_active_pair_and_local_renewal_running
    Certificates.set_requests(true)
    row = Certificates.issue('type'=>'acme', 'email'=>'admin@example.org', 'domains'=>'example.org', 'terms'=>true)
    cert, key = Certificates.send(:generate, ['example.org'])
    Certificates.stub(:order, [cert.to_pem, key]) { assert Certificates.tick }
    Certificates.set_requests(false)
    assert_raises(ArgumentError) { Certificates.revoke(row['id']) }
    Certificates.renew(row['id'])
    assert Store.get('certificates', row['id'])['deferred']
    local = Certificates.issue('type'=>'internal', 'domains'=>'internal.example.org')
    Certificates.renew(local['id'])
    Certificates.stub(:order, ->(*) { flunk 'network while paused' }) { assert Certificates.tick }
    assert_equal cert.serial, read_pair(row['id']).first.serial
    assert_equal 'ready', Store.get('certificates', local['id'])['status']
  end

  def read_pair(id)
    chain, key = Certificates.paths(id)
    [OpenSSL::X509::Certificate.new(File.read(chain)), OpenSSL::PKey.read(File.read(key))]
  end

  def test_admin_can_download_public_ca_only
    Gate.setup
    admin = Store.save('users', 'username' => 'admin', 'admin' => true, 'enabled' => true)
    token = Identity.issue('admin', Store.settings, admin)
    app = Rack::MockRequest.new(App.new)
    path = 'https://gate.test/certificates/ca.pem'
    headers = { 'HTTP_X_GATE_SCOPE' => 'admin', 'HTTP_X_GATE_IP' => '192.0.2.1' }
    assert_equal 303, app.get(path, headers).status
    response = app.get(path, headers.merge('HTTP_COOKIE' => "__Host-s_#{Identity.digest('admin')[0,12]}=#{token}"))
    assert_equal 200, response.status
    assert_equal Certificates.ca_pem, response.body
    refute_includes response.body, 'PRIVATE KEY'
  end

  def test_management_certificate_is_stable_and_tracks_domain
    cert, key = read_pair(nil)
    assert cert.check_private_key(key)
    assert cert.verify(key)
    assert OpenSSL::SSL.verify_certificate_identity(cert, '::1')
    Store.save('settings', Store.settings.merge('management_domain' => ''))
    refute Certificates.ensure_management
    Store.save('settings', Store.settings.merge('management_domain' => 'admin.example.net'))
    assert Certificates.ensure_management
    replacement = read_pair(nil).first
    assert OpenSSL::SSL.verify_certificate_identity(replacement, 'admin.example.net')
    refute Certificates.ensure_management
  end

  def test_fraction_applies_to_existing_and_new_certificates
    assert_equal 4, Certificates.renewal_divisor
    assert_equal 750, Certificates.renewal_time(0, 1000)
    row = Certificates.issue('type'=>'self_signed', 'domains'=>'test.example')
    initial = row.delete('valid_from')
    row['renew_at'] = 1
    Store.save('certificates', row)
    Certificates.setup
    current = Store.get('certificates',row['id'])
    assert_equal initial, current['valid_from']
    assert_equal Certificates.renewal_time(initial, row['expires_at']), current['renew_at']
    [32, 16, 8, 4, 2].each do |divisor|
      Certificates.recalculate_renewals(divisor.to_s)
      assert_equal row['expires_at'] - (row['expires_at'] - initial) / divisor, Store.get('certificates',row['id'])['renew_at']
    end
    %w[0 1 3 7 15 31 33 2.5].each { |bad| assert_raises(ArgumentError) { Certificates.recalculate_renewals(bad) } }
    assert_equal 2, Certificates.renewal_divisor
  end

  def test_hourly_check_and_explicit_wakeups
    Certificates::MANUAL_CHECK.clear
    Certificates.instance_variable_set(:@next_check, nil)
    capture_io do
      Certificates.run_worker(now: 0)
      assert_equal 1, Certificates.request_log.size
      Certificates.run_worker(now: 60)
      assert_equal 1, Certificates.request_log.size
      Certificates.request_check
      Certificates.request_check
      Certificates.run_worker(now: 120)
      assert_match(/Manual certificate check ·/, Certificates.request_log.first['message'])
      Certificates.run_worker(now: 3599)
      assert_equal 3, Certificates.request_log.size
      Certificates.run_worker(now: 3600)
      assert_match(/Scheduled certificate check ·/, Certificates.request_log.first['message'])
    end
  ensure
    Certificates.instance_variable_set(:@next_check, nil)
    Certificates::MANUAL_CHECK.clear
  end

  def test_scheduled_check_survives_restarts_without_deferring_pending_work
    Certificates::MANUAL_CHECK.clear
    Certificates.instance_variable_set(:@next_check, nil)
    capture_io do
      Certificates.run_worker(now: 0)
      marker = File.join(@tmp, 'run', 'certificate-check')
      assert File.file?(marker)
      restarted = Time.at(Time.now.to_i)
      completed = restarted - 600
      File.utime(completed, completed, marker)
      row = Certificates.issue('type'=>'self_signed', 'domains'=>'test.example')
      Certificates.renew(row['id'])
      Certificates.instance_variable_set(:@next_check, nil)
      Time.stub(:now, restarted) do
        assert Certificates.run_worker(now: 12), 'A queued renewal should still run after restart'
      end
      assert_equal completed, File.mtime(marker)
      assert_equal 1, Certificates.request_log.count { |entry| entry['message'].start_with?('Scheduled') }
      Certificates.run_worker(now: 3011)
      assert_equal 1, Certificates.request_log.count { |entry| entry['message'].start_with?('Scheduled') }
      Certificates.run_worker(now: 3012)
      assert_equal 2, Certificates.request_log.count { |entry| entry['message'].start_with?('Scheduled') }
      # Downtime longer than one interval causes one catch-up, not a backlog.
      Certificates.instance_variable_set(:@next_check, nil)
      # Age the marker instead of advancing the log clock across UTC midnight.
      before_downtime = Time.now - 7200
      File.utime(before_downtime, before_downtime, marker)
      Certificates.run_worker(now: 1)
      assert_equal 3, Certificates.request_log.count { |entry| entry['message'].start_with?('Scheduled') }
    end
  ensure
    Certificates.instance_variable_set(:@next_check, nil)
    Certificates::MANUAL_CHECK.clear
  end

  def test_local_ca_and_renew
    row = Certificates.issue('type' => 'internal', 'domains' => 'example.org, *.example.org')
    cert, key = read_pair(row['id'])
    assert cert.check_private_key(key)
    ca = OpenSSL::X509::Certificate.new(Certificates.ca_pem)
    assert cert.verify(ca.public_key)
    assert OpenSSL::SSL.verify_certificate_identity(cert, 'web.example.org')
    refute Certificates.tick
    Certificates.renew(row['id'])
    assert Certificates.tick
    new_cert = read_pair(row['id']).first
    refute_equal new_cert.serial, cert.serial
    assert new_cert.verify(ca.public_key)
  end

  def test_import_key_and_name_validation
    row = Certificates.issue('type' => 'self_signed', 'domains' => %w[example.org])
    pem, private_key = Certificates.paths(row['id']).map { |file| File.read(file) }
    options = { 'type' => 'import', 'domains' => ['example.org'], 'fullchain' => pem, 'private_key' => private_key }
    imported = Certificates.issue(options)
    refute_includes JSON.generate(imported), 'PRIVATE KEY'
    assert_equal 0o600, File.stat(Certificates.paths(imported['id']).last).mode & 0o777
    assert_raises(ArgumentError) { Certificates.issue(options.merge('domains' => ['a.example.net'])) }
    assert_raises(ArgumentError) { Certificates.issue(options.merge('private_key' => read_pair(nil).last.private_to_pem)) }
    assert_raises(ArgumentError) { Certificates.issue(options.merge('domains' => ["fake\nDNS:test"])) }
    assert_equal 2, Store.all('certificates').size
    Certificates.purge(imported['id'])
    refute File.exist?(Certificates.paths(imported['id']).first)
  end

  def test_dns_options_stored_encrypted_and_http_wildcards_rejected
    Certificates.set_requests(true)
    options = { 'type' => 'acme', 'domains' => ['*.example.org'], 'email' => 'admin@example.org', 'terms' => true }
    assert_raises(ArgumentError) { Certificates.issue(options) }
    assert_raises(ArgumentError) { Certificates.issue(options.merge('dns_provider' => '../../test')) }
    assert_raises(ArgumentError) { Certificates.issue(options.merge('dns_provider' => 'cloudflare')) }
    credentials = { 'api_token' => 'private-token', 'zone_id' => 'zone' }
    options.merge!('dns_provider' => 'cloudflare', 'dns_credentials' => credentials)
    assert_raises(ArgumentError) { Certificates.issue(options.merge('terms' => false)) }
    row = Certificates.issue(options)
    refute_includes JSON.generate(row), 'private-token'
    assert_equal credentials, JSON.parse(Store.decrypt(row['credentials_encrypted']))
    assert_equal 'pending', row['status']
    Certificates.stub(:client_for, ->(_) { raise 'private-token' }) do
      refute Certificates.tick
    end
    row = Store.get('certificates', row['id'])
    assert_equal 'error', row['status']
    refute_includes row['error'], 'private-token'
    assert_operator row['next_attempt'], :>, Time.now.to_i
  end

  def test_http_and_dns_cleanup_even_after_failed_validation
    challenge = Struct.new(:token, :record_content, :record_name, :file_content).new('proof', 'val', '_acme-challenge', 'key')
    def challenge.request_validation
      raise 'simulated failure'
    end
    auth = Struct.new(:domain, :http, :dns).new('example.org', challenge, challenge)
    assert_raises(RuntimeError) { Certificates.send(:http_challenge, auth) }
    assert_nil HttpChallenge.lookup(auth.domain, challenge.token)
    refute File.exist?(File.join(@tmp, 'acme'))
    provider = Minitest::Mock.new
    provider.expect(:create_txt, 3, ['_acme-challenge.example.org', 'val'])
    provider.expect(:delete_txt, true, [3])
    assert_raises(RuntimeError) { Certificates.send(:dns_challenge, auth, provider, 0) }
    provider.verify
  end

  def test_http_proofs_are_scoped_and_expire
    HttpChallenge.with_token('Example.org', 'Proof', 'first') do
      assert_nil HttpChallenge.lookup('example.org', 'proof')
      assert_nil HttpChallenge.lookup('other.org', 'Proof')
      assert_raises(ArgumentError) { HttpChallenge.with_token('example.org', 'Proof', 'second') {} }
      HttpChallenge.with_token('other.org', 'Proof', 'other') do
        assert_equal 'other', HttpChallenge.lookup('other.org', 'Proof')
        assert_equal 'first', HttpChallenge.lookup('example.org', 'Proof')
      end
      future = Process.clock_gettime(Process::CLOCK_MONOTONIC) + HttpChallenge::TTL + 1
      Process.stub(:clock_gettime, future) { assert_nil HttpChallenge.lookup('example.org', 'Proof') }
    end
    assert_nil HttpChallenge.lookup('example.org', 'Proof')
  end

  def test_successful_acme_exchange_with_local_ca
    Certificates.set_requests(true)
    require 'acme-client'
    ca, signing_key = Certificates.send(:authority)
    row = Certificates.issue('type' => 'acme', 'domains' => 'example.org', 'email' => 'admin@example.org',
                             'staging' => true, 'terms' => true)
    assert_equal 'pending', row['status']
    challenge = Struct.new(:token, :file_content, :status).new('proof', 'file-contents', 'pending')
    def challenge.request_validation
      self.status = HttpChallenge.lookup('example.org', token) == file_content ? 'valid' : 'invalid'
    end
    auth = Struct.new(:status, :http, :domain).new('pending', challenge, 'example.org')
    order = Struct.new(:authorizations, :status, :certificate).new([auth], 'ready')
    order.define_singleton_method(:finalize) do |csr:|
      raise unless challenge.status == 'valid' && csr.csr.verify(csr.csr.public_key)
      leaf = OpenSSL::X509::Certificate.new
      leaf.version = 2
      leaf.subject = csr.csr.subject
      leaf.public_key = csr.csr.public_key
      leaf.issuer = ca.subject
      leaf.serial = 18
      leaf.not_before = Time.now - 30
      leaf.not_after = Time.now + 90 * 86_400
      leaf.add_extension(OpenSSL::X509::ExtensionFactory.new.create_extension('subjectAltName', 'DNS:example.org'))
      leaf.sign(signing_key, OpenSSL::Digest::SHA256.new)
      self.certificate = leaf.to_pem + ca.to_pem
      self.status = 'valid'
    end
    client = Object.new
    client.define_singleton_method(:new_order) do |identifiers:|
      raise unless identifiers == ['example.org']
      order
    end
    Certificates.stub(:client_for, client) { assert Certificates.tick }
    current = Store.get('certificates', row['id'])
    assert_equal 'ready', current['status']
    assert_in_delta Time.now.to_i + 67.5 * 86_400, current['renew_at'], 20
    cert, key = read_pair(row['id'])
    assert cert.check_private_key(key)
    assert cert.verify(ca.public_key)
  end

  def test_token_providers_delete_only_the_id_returned_by_api
    providers = {
      'digitalocean' => { 'domain_record' => { 'id' => 80 } },
      'linode' => { 'id' => 80 },
      'dnsimple' => { 'data' => { 'id' => 80 } },
      'vultr' => { 'record' => { 'id' => 80 } },
      'cloudflare' => { 'result' => { 'id' => 80 }, 'success' => true },
      'porkbun' => { 'id' => 80, 'status' => 'SUCCESS' }
    }
    providers.each do |slug, response|
      fields = Certificates.providers.fetch(slug).fetch('fields')
      credentials = fields.to_h { |name| [name, name == 'zone' ? 'example.org' : '12'] }
      adapter = Certificates.send(:registry).fetch(slug).new(credentials)
      requests = []
      adapter.define_singleton_method(:request) do |method, path, **options|
        requests << [method, path, options]
        response
      end
      record = adapter.create_txt('_acme-challenge.a.example.org', 'some-value')
      assert_equal '80', record
      adapter.delete_txt(record)
      assert_equal 2, requests.length
      assert_includes requests[0].last[:body].values, 'some-value'
      assert requests[1][1].end_with?('/80')
      assert_raises(Certificates::OrderError) { adapter.delete_txt('../../omitted') }
    end
  end

  def test_hetzner_removes_only_the_created_value
    adapter = Certificates::HetznerCloud.new('api_token' => 'key', 'zone' => 'example.org')
    assert_raises(ArgumentError) { adapter.create_txt('_acme-challenge.other.org', 'a') }
    requests = []
    adapter.define_singleton_method(:request) do |_method, path, **options|
      requests << [path, options[:body]]
      { 'action' => { 'id' => 2, 'status' => 'success' } }
    end
    adapter.delete_txt(adapter.create_txt('_acme-challenge.example.org', 'v1'))
    assert_equal %w[add_records remove_records], requests.map { |path, _| path.split('/').last }
    assert_equal [{ value: '"v1"' }], requests.last.last[:records]
  end

  def test_netcup_refuses_ambiguous_cleanup
    adapter = Certificates::Netcup.new('api_key' => 'key', 'zone' => 'example.org', 'api_password' => 'pw', 'customer_number' => '1')
    actions = []
    adapter.define_singleton_method(:request) do |_, _, body:|
      actions << body[:action]
      { 'status' => 'success', 'responsedata' => { 'apisessionid' => 'session', 'dnsrecords' => [] } }
    end
    record = adapter.create_txt('_acme-challenge.example.org', 'code')
    assert_raises(Certificates::OrderError) { adapter.delete_txt(record) }
    assert_equal %w[login updateDnsRecords logout login infoDnsRecords logout], actions
  end
end
