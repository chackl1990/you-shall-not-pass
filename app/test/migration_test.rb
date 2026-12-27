# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/migration'
require_relative '../lib/access'
require_relative '../lib/proxy'

class MigrationTest < GateTest
  def setup
    super
    @previous = ENV['NPM_DIR']
    ENV['NPM_DIR'] = File.join(@tmp, 'npm')
    FileUtils.mkdir_p(File.join(ENV['NPM_DIR'], 'data'))
    @path = File.join(ENV['NPM_DIR'], 'data', 'database.sqlite')
    @source = SQLite3::Database.new(@path)
    @source.execute_batch <<~SQL
      CREATE TABLE proxy_host (id INTEGER, is_deleted INTEGER, domain_names TEXT, forward_host TEXT, forward_port INTEGER, access_list_id INTEGER, certificate_id INTEGER);
      INSERT INTO proxy_host VALUES (1, 0, '["a.example"]', 'a', 80, 1, 0), (2, 0, '["b.example"]', 'b', 8080, 2, 0), (3, 1, '["deleted.example"]', 'c', 80, 0, 0);
      CREATE TABLE access_list (id INTEGER, name TEXT, satisfy_any INTEGER);
      INSERT INTO access_list VALUES (1, 'Alpha', 1), (2, 'Beta', 1);
      CREATE TABLE access_list_auth (id INTEGER, access_list_id INTEGER, username TEXT, password TEXT);
      CREATE TABLE access_list_client (id INTEGER, access_list_id INTEGER, address TEXT, directive TEXT);
      CREATE TABLE stream (id INTEGER, incoming_port INTEGER, forwarding_host TEXT, forwarding_port INTEGER, tcp_forwarding INTEGER, udp_forwarding INTEGER);
      INSERT INTO stream VALUES (7, 9090, 'gamma', 9, 1, 1);
      CREATE TABLE redirection_host (id INTEGER, domain_names TEXT, forward_domain_name TEXT, forward_scheme TEXT, forward_http_code INTEGER);
      INSERT INTO redirection_host VALUES (9, '["d.example"]', 'e.example', 'auto', 301);
    SQL
  end

  def teardown
    @source.close
    ENV['NPM_DIR'] = @previous
    super
  end

  def test_native_dns_import_keeps_provider_but_discards_credentials
    @source.execute("CREATE TABLE certificate (id INTEGER,provider TEXT,domain_names TEXT,meta TEXT)")
    metadata = JSON.generate(dns_provider: 'route53', dns_provider_credentials: 'sensitive-test-value')
    @source.execute("INSERT INTO certificate VALUES (6,'letsencrypt',?,?)", [JSON.generate(['*.example.test']),metadata])
    [Migration.preview,Migration.import].each do |report|
      assert_equal 'route53', report.fetch('inventory').first.fetch('dns_provider')
      refute_includes JSON.generate(report), 'sensitive-test-value'
    end
    assert_empty Store.all('certificates')
  end

  def test_conflicting_credentials_are_restricted_to_the_imported_host
    @source.execute("INSERT INTO access_list_auth VALUES (1, 1, 'same', 'legacyA'), (2, 2, 'same', 'legacyB')")
    original = File.binread(@path)
    report = Migration.preview
    refute_includes JSON.generate(report), 'legacyA'
    assert_match(/credential conflict/, report['warnings'].join)
    assert_empty Store.all('users')
    assert_equal 3, report['counts']['hosts']
    counts = Migration.import['counts']
    assert_equal 2, counts['user_lists']
    assert_equal 2, counts['members']
    assert_empty Store.all('users')
    assert_equal %w[Alpha Beta], Store.all('user_lists').map { |l| l['name'] }
    assert_equal Store.all('user_lists').map { |l| l['id'] }, Store.all('members').map { |m| m['list_id'] }
    assert_equal original, File.binread(@path)
    a, b, d = Store.all('hosts')
    refute a['enabled']
    assert_equal true, a['http2']
    assert_equal '1.1', Proxy.upstream_version(a)
    assert_equal '1.1', Proxy.upstream_version(b)
    assert_equal 'and', a['logic']
    assert_equal '$scheme://e.example', d['redirect_url']
    stream = Store.all('streams').first
    assert_equal [false, true, true], stream.values_at('enabled', 'tcp', 'udp')
    refute_equal a['user_list_ids'], b['user_list_ids']
    assert_equal [], stream['user_list_ids']
    a['enabled'] = b['enabled'] = true
    assert Identity.password_user("hosts:#{a['id']}", a, 'same', 'legacyA')
    refute Identity.password_user("hosts:#{a['id']}", a, 'same', 'legacyB')
    assert Identity.password_user("hosts:#{b['id']}", b, 'same', 'legacyB')
    refute Identity.password_user('admin', {}, 'same', 'legacyB')
    assert_raises(ArgumentError) { Migration.import }
    assert_equal 1, Store.all('imports').length
  end

  def test_import_preserves_explicit_http2_preferences
    @source.execute('ALTER TABLE proxy_host ADD COLUMN http2_support INTEGER')
    @source.execute('UPDATE proxy_host SET http2_support = 0 WHERE id = 1')
    @source.execute('UPDATE proxy_host SET http2_support = 1 WHERE id = 2')
    Migration.import
    a, b = Store.all('hosts')
    assert_equal false, a['http2']
    assert_equal true, b['http2']
  end

  def test_first_match_overlaps_and_missing_references
    @source.execute("UPDATE proxy_host SET access_list_id=500 WHERE id = 2")
    @source.execute("INSERT INTO access_list_client VALUES (1,1,'10.0.0.1','allow'),(2,1,'10.0.0.0/8','deny'),(3,1,'all','allow')")
    Migration.import
    a, b = Store.all('hosts')
    assert_equal :allow, Access.check(a, '10.0.0.1', scope: 'hosts:1')
    assert_equal :deny, Access.check(a, '10.0.0.2', scope: 'hosts:1')
    assert_equal :allow, Access.check(a, '192.0.2.1', scope: 'hosts:1')
    assert_equal :allow, Access.check(a, '2001:db8::1', scope: 'hosts:1')
    assert_equal :deny, Access.check(b, '192.0.2.1', scope: 'hosts:2')
  end

  def test_ipv4_mapped_rules_do_not_override_the_ipv4_policy
    @source.execute_batch <<~SQL
      INSERT INTO access_list_client VALUES
        (1,1,'::ffff:192.0.2.0/120','allow'),(2,1,'192.0.2.5','allow'),(3,1,'all','deny'),
        (4,2,'::ffff:192.0.2.1','deny'),(5,2,'all','allow');
    SQL
    Migration.import
    a, b = Store.all('hosts')
    %w[192.0.2.1 ::ffff:192.0.2.1].each do |ip|
      assert_equal :deny, Access.check(a, ip, scope:'hosts:1')
      assert_equal :allow, Access.check(b, ip, scope:'hosts:2')
    end
    assert_equal :allow, Access.check(a,'::ffff:192.0.2.5',scope:'hosts:1')
    assert_equal :deny, Access.check(a,'2001:db8::1',scope:'hosts:1')
    assert_equal :allow, Access.check(b,'2001:db8::1',scope:'hosts:2')
  end

  def test_missing_certificate_does_not_open_an_http_host
    @source.execute("UPDATE proxy_host SET certificate_id=123 WHERE id=1")
    Migration.import
    assert_equal :deny, Access.check(Store.all('hosts').first, '192.0.2.1', scope: 'hosts:1')
  end

  def test_location_with_different_policy_stays_closed
    @source.execute("ALTER TABLE proxy_host ADD COLUMN locations TEXT")
    locations = [{'access_list_id'=>2, 'path'=>'/private', 'forward_host'=>'b', 'forward_port'=>80}]
    @source.execute("UPDATE proxy_host SET locations = ? WHERE id = 1", [JSON.generate(locations)])
    report = Migration.import
    assert_match(/overrides ACL/, report['warnings'].join)
    assert_equal :deny, Access.check(Store.all('hosts').first, '192.0.2.1', scope: 'hosts:1')
  end

  def test_imported_management_account_requires_review
    hash = BCrypt::Password.create('test-password-123', cost: 4).to_s
    secret = ROTP::Base32.random
    @source.execute_batch <<~SQL
      CREATE TABLE user (id INTEGER, name TEXT, email TEXT, roles TEXT);
      CREATE TABLE auth (id INTEGER, user_id INTEGER, type TEXT, secret TEXT, meta TEXT);
      INSERT INTO user VALUES (1,'Alice','alice@example.test','["admin"]');
    SQL
    @source.execute("INSERT INTO auth VALUES (1,1,'password',?,?)", [hash, JSON.generate('totp_enabled'=>true, 'totp_secret'=>secret)])
    report = Migration.import
    refute_includes report.to_s, secret
    refute_includes report.to_s, hash
    user = Store.all('users').first
    refute user['admin']
    refute user['enabled']
    assert user['totp_required']
    refute_equal secret, user['totp_secret']
    assert_equal secret, Store.decrypt(user['totp_secret'])
    assert Identity.matches?(user['password_hash'], 'test-password-123')
  end

  def test_basic_and_network_satisfy_any
    @source.execute("INSERT INTO access_list_auth VALUES (1,1,'robot','secret')")
    @source.execute("INSERT INTO access_list_client VALUES (1,1,'192.0.2.0/24','allow')")
    Migration.import
    host = Store.all('hosts').first
    assert_equal :allow, Access.check(host,'192.0.2.5',scope:'hosts:1')
    assert_equal :login, Access.check(host,'198.51.100.5',scope:'hosts:1')
    refute host['forward_auth']
  end

  def test_management_names_are_independent_from_list_members
    @source.execute("INSERT INTO access_list_auth VALUES (1,1,'alice','secret')")
    user = Store.save('users', 'username'=>'alice', 'admin'=>true, 'enabled'=>true,
                     'password_hash'=>Identity.password_hash('separate-admin-secret'))
    Migration.import
    host = Store.all('hosts').first.merge('enabled'=>true)
    member = Store.all('members').first
    assert_equal [member.fetch('list_id')], host['user_list_ids']
    refute_equal user['id'], member['id']
    refute Identity.password_user("hosts:#{host['id']}", host, 'alice', 'separate-admin-secret')
    refute Identity.password_user('admin', {}, 'alice', 'secret')
    assert Identity.password_user("hosts:#{host['id']}", host, 'alice', 'secret')
  end

  def test_duplicate_within_a_single_list_is_blocked
    @source.execute("INSERT INTO access_list_auth VALUES (1,1,'alice','secret'),(2,1,'alice','second')")
    report = Migration.import
    assert_match(/Duplicate Basic/, report['warnings'].join)
    refute Store.all('user_lists').first['enabled']
    host = Store.all('hosts').first
    assert_empty host['user_list_ids']
    assert_equal :deny, Access.check(host,'192.0.2.5',scope:'hosts:1')
  end

  def test_legacy_audit_omits_raw_metadata
    @source.execute("CREATE TABLE audit_log (id INTEGER, created_on TEXT, user_id INTEGER, action TEXT, object_type TEXT, object_id INTEGER, meta TEXT)")
    @source.execute("INSERT INTO audit_log VALUES (1,'2026-03-01 19:29:12',2,'update','proxy-host',7,'sensitive')")
    assert_equal 1, Migration.preview['counts']['audit']
    assert_empty Store.all('audit')
    Migration.import
    row = Store.all('audit').first
    assert_equal 'admin', row['scope']
    assert_equal 'NPM update proxy-host #7', row['action']
    refute_includes row.to_s, 'sensitive'
  end

  def test_import_pem
    cert = Certificates.issue('name' => 'example', 'domains' => ['a.example'], 'type' => 'self_signed')
    dir = File.join(ENV['NPM_DIR'], 'data/custom_ssl/npm-1')
    FileUtils.mkdir_p(dir)
    pem, key = Certificates.paths(cert['id'])
    FileUtils.cp(pem, File.join(dir, 'fullchain.pem'))
    FileUtils.cp(key, File.join(dir, 'privkey.pem'))
    @source.execute("CREATE TABLE certificate (id INTEGER, provider TEXT, domain_names TEXT)")
    @source.execute(%q{INSERT INTO certificate VALUES (1, 'other', '["a.example"]')})
    @source.execute("UPDATE proxy_host SET certificate_id=1 WHERE id=1")
    report = Migration.import
    assert_equal 1, report['counts']['certificates']
    refute_includes report.to_s, 'PRIVATE KEY'
    assert_equal 'import', Store.get('certificates', Store.all('hosts').first['certificate_id'])['type']
  end

  def test_cannot_import_changed_source_after_review
    preview = Migration.preview
    @source.execute("UPDATE stream SET forwarding_port=10")
    assert_raises(ArgumentError) { Migration.import(preview.fetch('snapshot')) }
    assert_empty Store.all('streams')
  end

  def test_failed_import_rolls_back_every_record
    @source.execute("UPDATE proxy_host SET domain_names='broken' WHERE id = 2")
    assert_raises(ArgumentError) { Migration.import }
    assert_empty Store.all('hosts')
    assert_empty Store.all('imports')
  end
end
