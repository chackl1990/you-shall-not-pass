# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'

class BlockStatsTest < GateTest
  METRIC = 'youshallnotpass_http_blocked_requests_total'
  ADMIN = {'admin'=>true}.freeze

  def setup
    super
    @host = Store.save('hosts', 'name'=>"Site \"one\"\\proxy\nedge", 'domains'=>['test.example'])
    @scope = "hosts:#{@host['id']}"
    @stream = Store.save('streams', 'name'=>'Console', 'auth_domain'=>'relay.example')
    @relay = "streams:#{@stream['id']}"
    Logbook.refresh_servers(startup: true)
    FileUtils.mkdir_p(Logbook.directory)
    @traffic = LiveTraffic.new(events: true)
    @monitor = Monitoring.new(traffic:@traffic, status:Struct.new(:read).new(nil))
    @now = Time.now.to_i
  end

  def teardown
    @traffic.close
    super
  end

  def event(reason, code:444, scope:@scope, source:'access-denied', ip:'192.0.2.1', at:@now)
    url = scope == @scope ? 'https://test.example/path' : ''
    %Q({"scope":"#{scope}","ip":"#{ip}","time":"#{at}.001","method":"GET","bytes":0,"duration":0.001,"status":#{code},"url":"#{url}","gateway":0,"received":50,"source":"#{source}","scheme":"https","block":"#{reason}"}\n)
  end

  def collect(*lines)
    File.open(Logbook.active,'a') { |io| io.write(lines.join) }
    @monitor.sample(now:@now)
    AccessArchive.flush
    @monitor.prometheus(now:@now)
  end

  def test_block_metrics_and_archive_use_the_same_reason_for_both_responses
    row = event('deny_list')
    legacy = JSON.parse(row).merge('status'=>403, 'time'=>Time.at(@now).utc.iso8601)
    assert_match LiveTraffic::ANGIE_LINE, row
    assert_match LiveTraffic::ANGIE_LINE, event('')
    refute_match LiveTraffic::ANGIE_LINE, JSON.generate(legacy)
    body = collect(row, row, JSON.generate(legacy) + "\n", event('global_block', scope:@relay),
                   event('hard_lock', scope:'admin'), event('global_block', scope:'metrics'),
                   event('unassigned_host', scope:'default', source:'nginx'))
    host = %(scope="host",host_id="#{@host['id']}",host_name=") + 'Site \"one\"\\\\proxy\nedge"'
    assert_includes body, "# TYPE #{METRIC} counter\n"
    assert_includes body, %(#{METRIC}{#{host},reason="deny_list",status="444"} 2\n)
    assert_includes body, %(#{METRIC}{#{host},reason="deny_list",status="403"} 1\n)
    assert_includes body, %(#{METRIC}{scope="stream",stream_id="#{@stream['id']}",stream_name="Console",reason="global_block",status="444"} 1\n)
    assert_includes body, %(#{METRIC}{scope="default",reason="unassigned_host",status="444"} 1\n)
    assert_includes body, %(#{METRIC}{scope="admin",reason="hard_lock",status="444"} 1\n)
    assert_includes body, %(#{METRIC}{scope="metrics",reason="global_block",status="444"} 1\n)
    refute_includes body, 'test.example'
    refute_includes body, '192.0.2.1'
    assert_equal 4, @traffic.totals[:requests]
    assert_equal 1, @traffic.unassigned[:client_errors]
    assert_equal 3, @traffic.host_counts.fetch(@host['id'])[3]
    assert_equal 'deny_list', AccessArchive.recent(ADMIN, [], scope:@scope, ip:'').first.fetch('block')
    lines = Logbook.text('access', ADMIN, scope:@scope, search:'4xx path').map(&:last)
    assert_equal 3, lines.size
    assert_equal "444 0 access-denied reason=deny_list https://test.example/path\n", lines.first.partition('GET ').last
    assert_includes Logbook.text('access', ADMIN, scope:@relay).first.last, 'reason=global_block'
    assert_includes Logbook.text('default', ADMIN).first.last, '444 0 nginx reason=unassigned_host'
  end

  def test_invalid_requests_have_separate_counters_and_filterable_archives
    Store.save('settings', Store.settings.merge('persist_unassigned_http'=>true))
    Logbook.refresh_servers
    invalid = event('invalid_request', scope:'default', source:'angie')
    unassigned = event('unassigned_host', scope:'default', source:'angie')
    unassigned.sub!('"url":""', '"url":"unknown.test"')
    invalid.sub!('"url":""', '"url":"bad.test/private?secret"')
    body = collect(invalid, unassigned,
                   event('invalid_request', scope:'default', source:'angie', code:400),
                   event('invalid_request', scope:'default', source:'upstream'),
                   event('invalid_request', source:'angie'))
    assert_includes body, %(#{METRIC}{scope="default",reason="invalid_request",status="444"} 1\n)
    assert_includes body, %(#{METRIC}{scope="default",reason="unassigned_host",status="444"} 1\n)
    assert_equal 2, @traffic.blocked_counts.fetch('default').size
    %w[invalid_request unassigned_host].each do |reason|
      lines = Logbook.text('default', ADMIN, search:"reason=#{reason}").map(&:last)
      assert_equal 1, lines.size
      expected = reason == 'invalid_request' ? '/' : 'unknown.test'
      assert_includes lines.first, "reason=#{reason} host=#{expected}"
      refute_includes lines.first, 'private'
      refute_includes lines.first, 'upstream'
    end
    assert_raises(Management::Forbidden) { Logbook.text('default', {'id'=>88}, search:'invalid_request') }
    # Network archives rotate by the active file's UTC modification day.
    yesterday = Time.at(@now - 86_400)
    File.utime(yesterday, yesterday, LogFiles.active('default'))
    AccessArchive.rotate(now:@now)
    history = AccessArchive.history(ADMIN, [], scope:'', ip:'', cursor:'', kind:'default', search:'reason=invalid_request')
    assert_equal 1, history[:lines].length
    assert_includes history[:lines].first, 'reason=invalid_request'
    assert_raises(Management::Forbidden) do
      AccessArchive.history({'id'=>88}, [], scope:'', ip:'', cursor:'', kind:'default', search:'invalid_request')
    end
  end

  def test_untrusted_or_missing_reasons_cannot_create_series_or_leak_into_logs
    rows = [event('deny_list', source:'upstream', code:403), event('unknown_secret'),
            event('hard_lock', code:401), event('global_block', code:200), event(''),
            event('unassigned_host', source:'nginx'), event('global_block', source:'nginx'),
            event('deny_list').sub(',"block":"deny_list"', '')]
    body = collect(*rows)
    refute_includes body, "#{METRIC}{"
    assert_empty @traffic.blocked_counts
    assert_equal rows.size, @traffic.totals[:requests]
    assert_empty RamEvents.recent.filter_map { |row| row['block'] }
    lines = Logbook.text('access', ADMIN, scope:@scope).map(&:last)
    assert_equal rows.size, lines.size
    refute_match(/reason=|unknown_secret/, lines.join)
    assert_includes lines.first, '403 0 upstream https://'
  end

  def test_counters_do_not_require_persistence_or_client_details_and_prune_removed_scopes
    Store.save('hosts', @host.merge('persist_access_log'=>false))
    Store.save('settings', Store.settings.merge('persist_unassigned_http'=>false))
    Logbook.refresh_servers
    body = collect(event('default_deny', ip:''), event('cloudflare_required', code:403),
                   event('unassigned_host', scope:'default', source:'nginx'), event('global_block', scope:'hosts:999999'))
    assert_includes body, 'reason="default_deny",status="444"} 1'
    assert_includes body, 'reason="cloudflare_required",status="403"} 1'
    refute_includes body, '999999'
    assert_equal ['default', @scope], @traffic.blocked_counts.keys.sort
    assert_empty Logbook.text('access', ADMIN)
    assert_empty Logbook.text('default', ADMIN)
    Store.delete('hosts', @host['id'])
    Logbook.refresh_servers
    @now += Logbook.log_interval
    body = collect
    refute_includes body, 'reason="default_deny"'
    assert_equal ['default'], @traffic.blocked_counts.keys
  end

  def test_rotated_blocks_stay_searchable_and_scoped
    yesterday = @now - 86_400
    collect(event('global_block', at:yesterday), event('deny_list', scope:@relay, at:yesterday))
    AccessArchive.rotate(now:@now)
    assert_equal 2, Dir[File.join(@tmp, 'logs', '{hosts,streams}', '**', '*.log.gz')].size
    history = AccessArchive.history({'id'=>777}, [@scope], scope:'', ip:'', cursor:'', search:'444 path')
    assert_equal 1, history[:lines].length
    assert_includes history[:lines].first, 'reason=global_block'
    assert_nil history[:cursor]
    hidden = AccessArchive.history({'id'=>777}, [@scope], scope:'', ip:'', cursor:'', search:'-global_block')
    assert_empty hidden[:lines]
  end
end
