# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/access'
require_relative '../lib/portal_policy'

class AccessTest < GateTest
  IP = '203.0.113.12'
  SCOPE = 'hosts:2'

  def list(type, *entries, **options)
    row = { 'name' => type, 'type' => type, 'entries' => entries }.merge(options.transform_keys(&:to_s))
    Store.save('lists', Access.validate!(row))
  end

  def lock(type, rule = IP, scope = SCOPE)
    Store.save('locks', Access.validate_lock!('scope' => scope, 'rule' => rule, 'type' => type))
  end

  def settings(**options)
    Store.save('settings', Access.validate_settings!(Store.settings.merge(options.transform_keys(&:to_s))))
  end

  def decide(host, ip = IP, peer: ip)
    Access.check(host, ip, peer: peer, scope: SCOPE)
  end

  def test_static_index_never_caches_access_or_otp_decisions
    row = list('network', '203.0.113.0/24')
    host = {'allow_ids'=>[row['id']], 'default_rule'=>'deny', 'otp_bypass_ids'=>[row['id']]}
    assert_equal :allow, decide(host)
    assert Access.skip_otp?(host, IP)
    assert_equal :deny, decide(host, '192.0.2.1')
    Store.db.transaction(rollback: :always) do
      Store.save('lists', row.merge('entries'=>['192.0.2.0/24']))
      assert_equal :deny, decide(host)
      refute Access.skip_otp?(host, IP)
    end
    assert_equal :allow, decide(host)
    Store.save('lists', row.merge('type'=>'ip'))
    refute Access.skip_otp?(host, IP)
    Store.save('lists', row.merge('enabled'=>false))
    assert_equal :deny, decide(host)
    refute Access.skip_otp?(host, IP)
  end

  def test_mixed_lists_match_static_entries_and_cached_dns_but_never_exempt_otp
    mixed = list('mixed', '10.0.0.0/8', '192.0.2.1-192.0.2.8', '2001:db8::1', 'home-office.example.org')
    host = {'allow_ids'=>[mixed['id']], 'default_rule'=>'deny', 'otp_bypass_ids'=>[mixed['id']]}
    Feeds.stub(:dns, ->(name) { name == 'home-office.example.org' ? [IP] : [] }) do
      %w[10.0.0.1 192.0.2.8 2001:db8::1 203.0.113.12].each do |ip|
        assert_equal :allow, decide(host, ip)
        refute Access.skip_otp?(host, ip)
      end
      assert_equal :deny, decide(host, '192.0.2.9')
    end
    assert_raises(ArgumentError) { list('mixed', 'example.org', '10.0.0.0/55') }
  end

  def test_feed_schedule_tracks_edits_rollbacks_and_disabled_lists
    Store.save('settings', Store.settings.merge('geoip_source'=>'paused'))
    mixed = list('mixed', '10.0.0.0/8', 'office.example.org')
    feed = list('feed', url:'https://example.org/feed')
    calls = []
    Feeds.stub(:resolve, ->(name) { calls << name }) do
      Feeds.stub(:refresh, ->(row) { calls << row['url'] }) do
        2.times { Feeds.tick }
        assert_equal %w[office.example.org https://example.org/feed] * 2, calls
        calls.clear
        Store.db.transaction(rollback: :always) do
          Store.save('lists', mixed.merge('entries'=>['temp.example.org']))
          Store.delete('lists', feed['id'])
          Feeds.tick
        end
        Feeds.tick
        assert_equal %w[temp.example.org office.example.org https://example.org/feed], calls
        calls.clear
        Store.save('lists', mixed.merge('enabled'=>false))
        Store.save('lists', feed.merge('url'=>'https://example.org/other'))
        Feeds.tick
        assert_equal ['https://example.org/other'], calls
      end
    end
  end

  def test_no_lists_preinstalled
    assert_empty Store.all('lists')
    Store.save('settings', Store.settings.merge('geoip_source'=>'paused'))
    Feeds.tick
    assert_empty Store.all('lists')
    assert_equal :allow, decide({})
    assert_equal :deny, decide({ 'default_rule' => 'deny' })
    assert_equal :login, decide({ 'login' => 'basic' })
  end

  def test_lock_lookup_uses_current_scope_and_immediate_changes
    lock('white', IP, 'streams:2')
    lock('soft')
    global = lock('hard', IP, 'global')
    assert_equal :hard, Access.lock(SCOPE.b, IP)
    assert_equal :white, Access.lock('streams:2', IP)
    Store.save('locks', global.merge('expires_at'=>Time.now.to_i - 1))
    assert_equal :soft, Access.lock(SCOPE, IP)
    assert_nil Access.lock('hosts:3', IP)
  end

  def test_rule_conflicts_and_explicit_exemptions
    allow = list('ip', IP)['id']
    deny = list('network', '203.0.113.8/29')['id']
    host = { 'allow_ids' => [allow], 'deny_ids' => [deny], 'login' => 'gui' }
    assert_equal :deny, decide(host)
    host['conflict'] = 'allow'
    assert_equal :login, decide(host)
    host['bypass_ids'] = [allow]
    assert_equal :allow, decide(host)
    assert_equal :deny, decide(host, '203.0.113.10')
    assert_equal :login, decide(host, '203.0.113.1')
    host['logic'] = 'or'
    assert_equal :allow, decide(host)
    assert_equal :login, decide(host, '203.0.113.10')
    settings(global_ids: [deny])
    lock('white')
    assert_equal :deny, decide(host)
    assert_equal :deny, Access.check(nil, IP, scope: 'admin')
  end

  def test_compact_ranges_merge_overlaps_and_adjacency_within_each_family
    entries = %w[192.0.2.8-192.0.2.10 192.0.2.0/29 192.0.2.2 192.0.2.15
                 2001:db8::4-2001:db8::a 2001:db8::/125 ::ffff:192.0.2.11]
    index = Access::Ranges.new(entries)
    ranges = entries.map { |value| Access.range(value) }
    %w[192.0.1.255 192.0.2.0 192.0.2.7 192.0.2.8 192.0.2.11 192.0.2.12 192.0.2.15 192.0.2.16
       :: 2001:db8:: 2001:db8::a 2001:db8::b].each do |ip|
      address = Access.address(ip)
      expected = ranges.any? { |r| r.begin.family == address.family && r.cover?(address) }
      assert_equal expected, index.include?(address), ip
    end
    refute Access::Ranges.new([]).include?(Access.address('::1'))
    assert_raises(ArgumentError) { Access::Ranges.new(['::ffff:192.0.2.0/120']) }
  end

  def test_network_forms_and_dual_stack
    ranges = Access::Ranges.new(['192.0.2.90/24', '2001:db8::1-2001:db8::5', '2001:db8::2/127', '::1'])
    %w[192.0.2.0 192.0.2.255 2001:db8::1 2001:db8::5 ::1 ::ffff:192.0.2.100].each do |ip|
      assert ranges.include?(Access.address(ip))
    end
    refute ranges.include?(Access.address('2001:db8::6'))
    refute ranges.include?(Access.address('0.0.0.1'))
    %w[10.0.0.2-10.0.0.1 127.0.0.1-::1 192.0.2.2/40 0.0.0.0/ ::1%eth0].each do |bad|
      assert_raises(ArgumentError) { list('network', bad) }
    end
    assert_raises(ArgumentError) { list('ip', '192.0.2.3/24') }
    assert_raises(ArgumentError) { list('dns', 'localhost') }
  end

  def test_nested_list_and_cycle
    single = list('ip', IP)
    combined = list('combined', list_ids: [single['id']])
    upper = list('combined', list_ids: [combined['id']])
    host = { 'deny_ids' => [upper['id']] }
    assert_equal :deny, decide(host)
    assert_equal :allow, decide(host, '::1')
    assert_raises(ArgumentError) { Access.validate!(combined.merge('list_ids' => [upper['id']])) }
    Store.delete('lists', single['id'])
    assert_equal :deny, decide(host, '::1')
  end

  def test_lock_precedence_and_per_host_counts
    4.times { refute Access.attempt(SCOPE, IP, false) }
    assert Access.attempt(SCOPE, IP, true)
    4.times { refute Access.attempt(SCOPE, IP, false) }
    assert_nil Access.lock(SCOPE, IP)
    refute Access.attempt(SCOPE, IP, false)
    assert_equal :soft, Access.lock(SCOPE, IP)
    assert_equal :login, decide({ 'login' => 'gui' })
    refute Access.attempt(SCOPE, IP, true)
    assert Access.attempt('admin', IP, true)
    assert_nil Access.lock('streams:2', IP)
    lock('hard', '203.0.113.1-203.0.113.13', 'global')
    assert_equal :deny, decide({})
    assert_equal :hard, Access.lock(SCOPE, IP)
    white = lock('white', '203.0.113.0/24')
    assert_equal :allow, decide({})
    assert_equal :white, Access.lock(SCOPE, IP)
    refute Access.attempt(SCOPE, IP, false)
    assert Access.attempt(SCOPE, IP, true)
    Store.delete('locks', white['id'])
    assert_equal :hard, Access.lock(SCOPE, IP)
    assert_equal 14, Store.all('login_logs').count
    assert_empty Store.db[:failed_attempts].all
  end

  def test_forwarded_ip_trust_and_cloudflare
    settings(trusted_proxies: ['10.0.0.0/8'])
    assert_equal IP, Access.client_ip(IP, '1.2.3.4', '10.0.0.1')
    assert_equal IP, Access.client_ip('10.0.0.1', "1.2.3.4, #{IP}, 10.1.1.3")
    assert_equal IP, Access.client_ip('10.0.0.1', '', IP)
    host = { 'cloudflare_only' => true }
    peer = '192.0.2.10'
    assert_equal :deny, decide(host, IP, peer: peer)
    Feeds.update('cloudflare', ['192.0.2.0/24'], 3600)
    assert_equal :allow, decide(host, IP, peer: peer)
    assert_equal :deny, decide(host)
    assert_equal IP, Access.client_ip(peer, nil, IP, cloudflare: true)
    assert_equal peer, Access.client_ip(peer, IP)
  end

  def test_cloudflare_requirement_precedes_host_lists_and_or_login
    peer = '192.0.2.10'
    Feeds.update('cloudflare', ['192.0.2.0/24'], 3600)
    visitor = Access.client_ip(peer, nil, IP, cloudflare: true)
    assert_equal peer, Access.client_ip(peer, nil, nil, cloudflare: true)
    office = list('ip', IP)['id']
    host = {'cloudflare_only'=>true, 'allow_ids'=>[office], 'default_rule'=>'deny'}
    assert_equal :deny, decide(host, visitor)
    assert_equal :allow, decide(host, visitor, peer: peer)
    host.merge!('deny_ids'=>[office], 'conflict'=>'deny', 'login'=>'gui')
    assert_equal :deny, decide(host, visitor, peer: peer)
    host['logic'] = 'or'
    assert_equal :login, decide(host, visitor, peer: peer)
    assert_equal :deny, decide(host, visitor)
    host['conflict'] = 'allow'
    assert_equal :allow, decide(host, visitor, peer: peer)
  end

  def global_status(peer, **headers)
    frame = {'scope'=>'global', 'op'=>'global', 'peer'=>peer}.merge(headers.transform_keys(&:to_s))
    PortalPolicy.new.call(frame, access: true).first
  end

  def test_global_routes_check_the_verified_cloudflare_visitor_and_edge
    edge = '192.0.2.10'
    other = '203.0.113.99'
    Feeds.update('cloudflare', ['192.0.2.0/24', '2001:db8:1::/48'], 3600)
    settings(global_ids: [list('ip', IP, '2001:db8:2::1')['id']])
    lock('white', IP, 'global')
    assert_equal 403, global_status(edge, cf: IP, xff: other)
    assert_equal 403, global_status('2001:db8:1::10', cf: '2001:db8:2::1')
    assert_equal 204, global_status(edge, cf: other)
    assert_equal 204, global_status(edge)
    assert_equal 403, global_status(edge, cf: '999.999.999.999')
    settings(global_ids: [list('ip', edge)['id']], trusted_proxies: [edge])
    assert_equal 403, global_status(edge, cf: other, xff: other)
  end

  def test_global_routes_preserve_the_normal_proxy_policy_for_other_peers
    Feeds.update('cloudflare', ['192.0.2.0/24'], 3600)
    settings(global_ids: [list('ip', IP)['id']], trusted_proxies: ['10.0.0.1'])
    assert_equal 403, global_status(IP, cf: '203.0.113.99')
    assert_equal 204, global_status('203.0.113.99', cf: IP)
    assert_equal 403, global_status('10.0.0.1', cf: '203.0.113.99', xff: IP)
    assert_equal 403, global_status('10.0.0.1', real: IP)
    assert_equal 204, global_status('10.0.0.1', cf: IP, real: '203.0.113.99')
  end

  def test_global_hard_lock_is_independent_of_assigned_lists
    settings(geoip_source: 'paused', global_ids: [])
    edge = '192.0.2.10'
    lock('hard', IP, 'global')
    Feeds.stub(:refresh_cloudflare, -> { Feeds.update('cloudflare', ['192.0.2.0/24'], 3600) }) { Feeds.tick }
    assert_equal 204, global_status(edge, cf: '203.0.113.99')
    assert_equal 403, global_status(edge, cf: IP)
    lock('white', IP, 'global')
    assert_equal 204, global_status(edge, cf: IP)
    settings(global_ids: [list('ip', IP)['id']])
    assert_equal 403, global_status(edge, cf: IP)
  end

  def test_global_routes_require_current_ranges_only_when_cloudflare_metadata_matters
    edge = '192.0.2.10'
    settings(geoip_source: 'paused')
    Feeds.stub(:refresh_cloudflare, -> { flunk 'No Cloudflare policy' }) { Feeds.tick }
    assert_equal 204, global_status(edge, cf: IP)
    settings(global_ids: [list('ip', IP)['id']])
    assert_equal 403, global_status(edge, cf: IP)
    assert_equal 204, global_status(edge)
    refreshed = 0
    Feeds.stub(:refresh_cloudflare, lambda {
      refreshed += 1
      Feeds.update('cloudflare', ['192.0.2.0/24'], 3600)
    }) { 2.times { Feeds.tick } }
    assert_equal 1, refreshed
    assert_equal 204, global_status(edge, cf: '203.0.113.99')
    Feeds.source('cloudflare').update(expires_at: Time.now.to_i - 1)
    assert_equal 403, global_status(edge, cf: '203.0.113.99')
    assert_equal 204, global_status(edge)
  end

  def test_dns_last_known_good_until_grace
    dns = list('dns', 'home.Example.org')
    host = { 'allow_ids' => [dns['id']], 'default_rule' => 'deny' }
    assert_equal :deny, decide(host)
    key = 'dns:home.example.org'
    Feeds.update(key, [IP], -30, grace: 100)
    Feeds.failed(key, IOError.new)
    assert_equal :allow, decide(host)
    Feeds.source(key).update(expires_at: Time.now.to_i - 1)
    assert_equal :deny, decide(host)
  end

  def test_feed_formats
    assert_equal [IP], Feeds.parse("# comment\n#{IP};test\n#{IP}", {})
    assert_equal [IP], Feeds.parse("name,#{IP}", { 'format' => 'csv', 'column' => 1 })
    assert_equal [IP], Feeds.parse([IP].to_json, { 'format' => 'json' })
    assert_equal [IP], Feeds.parse({ 'cidr' => IP }.to_json, { 'format' => 'ndjson', 'column' => 'cidr' })
    assert_raises(ArgumentError) { Feeds.parse('', {}) }
    assert_raises(ArgumentError) { Feeds.parse('invalid address', {}) }
    Feeds.catalog.each { |item| Feeds.validate!(item) }
  end

  def test_feed_rejects_non_public_targets
    %w[http://example.org https://example.org:8080 https://token@example.org].each do |uri|
      assert_raises(ArgumentError) { Feeds.url(uri) }
    end
    %w[::1 ::ffff:10.1.1.1 100.64.0.1 169.254.169.254 127.0.0.1 fe80::1 fc00::1 64:ff9b::a00:1].each do |ip|
      refute Feeds.public_ip?(IPAddr.new(ip))
    end
    assert Feeds.public_ip?(IPAddr.new('1.1.1.1'))
    assert_raises(ArgumentError) { Feeds.download('https://127.0.0.1/') }
  end

  def test_feed_snapshot_keeps_last_good_on_failure_and_invalidates_on_change
    row = list('feed', url: 'https://example.org/test')
    host = { 'deny_ids' => [row['id']] }
    key = Feeds.key_for(row)
    assert_equal :deny, decide(host)
    Feeds.update(key, ['203.0.113.0/24'], 500)
    Feeds.failed(key, ArgumentError.new('private'))
    assert_equal :deny, decide(host)
    assert_equal :allow, decide(host, '::1')
    refute_includes Feeds.status(row)['status'], 'private'
    Feeds.update(key, ['::1'], 500)
    assert_equal :allow, decide(host)
    assert_equal 1, Feeds.status(row)['removed']
    Store.save('lists', row.merge('url' => 'https://example.org/new'))
    assert_equal :deny, decide(host)
  end

  def test_country_without_database_fails_closed
    countries = list('country', 'AT', 'CH')
    assert_equal :deny, decide({ 'deny_ids' => [countries['id']] })
    assert_raises(ArgumentError) { list('country', 'Asia') }
  end

  def test_log_retention
    Store.save('login_logs', 'scope' => 'admin', 'ip' => IP, 'at' => 0)
    Access.attempt('admin', IP, true)
    Store.save('settings', Store.settings.merge('geoip_source'=>'paused'))
    Feeds.tick
    assert_equal 2, Store.all('login_logs').size
    Logbook.retention(now: Time.now.to_i)
    assert_equal 1, Store.all('login_logs').size
  end

  def test_log_scope_and_filters
    assigned = Store.save('hosts', 'name' => 'Manager dashboard', 'manager_ids' => [9])
    manager = { 'id' => 9, 'enabled' => true }
    scope = "hosts:#{assigned['id']}"
    Access.attempt('admin', IP, true)
    Access.attempt(scope, IP, true)
    Access.attempt(scope, '::1', false)
    Access.attempt('hosts:999', IP, true)
    assert_equal 2, Access.recent_log('login_logs', manager).size
    assert_empty Access.recent_log('login_logs', manager, scope: 'admin')
    assert_equal ['::1'], Access.recent_log('login_logs', manager, result: 'failed').map { |r| r['ip'] }
    assert_equal [IP], Access.recent_log('login_logs', manager, ip: '203.0').map { |r| r['ip'] }
    [scope, 'admin', 'streams:1'].each do |target|
      RamEvents.record({'scope'=>target,'ip'=>IP,'status'=>200,'bytes'=>0},Time.now.to_i)
    end
    assert_equal [scope], Access.recent_log('access', manager).map { |r| r['scope'] }
    assert_equal 3, Access.recent_log('access', { 'admin' => true }).size
  end

  def test_otp_exemption_preserves_gui_password_and_assignment_checks
    host = { 'login' => 'gui_totp', 'otp_bypass_ids' => [list('ip', IP)['id'], list('network', '2001:db8::/64')['id']] }
    assert Access.skip_otp?(host, IP)
    assert Access.skip_otp?(host, '2001:db8::1')
    refute Access.skip_otp?(host, '2001:db8:0:1::1')
    assert_equal :login, decide(host)
    assert_equal :login, decide(host.merge('login' => 'gui'))
    assert_equal :login, decide(host.merge('login' => 'basic'))
  end

  def test_totp_only_exemption_respects_policy_and_locks
    id = list('ip', IP)['id']
    host = { 'login' => 'totp', 'otp_bypass_ids' => [id] }
    assert_equal :allow, decide(host)
    assert_equal :login, decide(host, '203.0.113.13')
    assert_equal :deny, decide(host.merge('default_rule' => 'deny'))
    assert_equal :login, decide(host.merge('default_rule' => 'deny', 'logic' => 'or'))
    assert_equal :deny, decide(host.merge('cloudflare_only' => true))
    assert_equal :deny, decide(host.merge('deny_ids' => [id]))
    lock('soft')
    assert_equal :login, decide(host)
    lock('hard')
    assert_equal :deny, decide(host)
    lock('white')
    assert_equal :allow, decide(host)
    settings(global_ids: [id])
    assert_equal :deny, decide(host)
  end

  def test_otp_exemption_requires_valid_static_lists
    valid = list('ip', IP)['id']
    off = list('ip', IP, enabled: false)['id']
    combined = list('combined', list_ids: [valid])['id']
    broken = Store.save('lists', 'name' => 'broken', 'type' => 'ip', 'entries' => ['0.0.0.0/0'])['id']
    [nil, [], valid, [off], [combined], [valid, 9999], [valid, broken], [valid, combined], ['1']].each do |ids|
      host = { 'login' => 'totp', 'otp_bypass_ids' => ids, 'skip_otp' => true }
      refute Access.skip_otp?(host, IP)
      assert_equal :login, decide(host)
    end
    refute Access.skip_otp?({ 'otp_bypass_ids' => [valid] }, 'bad-address')
    refute Access.skip_otp?(nil, IP)
  end

  def test_import_safety_block_precedes_allow_and_login_bypasses
    ids = [list('ip', IP)['id']]
    blocked = { 'migration_blocked' => true, 'login' => 'totp', 'allow_ids' => ids,
                'logic' => 'or', 'bypass_ids' => ids, 'otp_bypass_ids' => ids }
    assert_equal :deny, decide(blocked)
    assert_equal :deny, Access.check(blocked, IP, scope: 'streams:1')
    assert_equal :allow, decide(blocked.merge('migration_blocked' => false))
  end
end
