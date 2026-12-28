# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/access'
require_relative '../lib/management'
require_relative '../lib/live_traffic'
require 'stringio'
require 'socket'
require 'net/http'
require 'timeout'

class LogbookTest < GateTest
  def setup
    super
    @admin = { 'admin' => true }
    @manager = { 'id' => 17, 'username' => 'operator' }
    @host = Store.save('hosts', 'name' => 'Managed', 'manager_ids' => [17])
    @scope = "hosts:#{@host['id']}"
    other = Store.save('hosts', 'name' => 'Unassigned')
    @other = "hosts:#{other['id']}"
    @now = Time.now.to_i
    FileUtils.mkdir_p(Logbook.directory)
    @meter = LiveTraffic.new(events:true)
  end

  def teardown
    @meter.close
    super
  end

  def line(code = 200, scope: @scope, at: @now)
    JSON.generate(scope: scope, status: code, ip: '192.0.2.1', time: Time.at(at).utc.iso8601,
                  received: 100, bytes: 42, method: 'GET', uri: '/private', host: 'token.example') + "\n"
  end

  def test_existing_history_keeps_totals_and_adds_received_without_management
    Store.db.alter_table(:http_hours) { drop_column :received }
    Store.db[:http_hours].insert(at: @now / 3600 * 3600, scope: @scope,
                                 requests: 2, bytes: 42, client_errors: 0, server_errors: 0)
    Logbook.setup
    assert_equal 0, Logbook.history(@admin, now: @now).last[:received]
    [@scope, 'admin', 'default'].each do |scope|
      RamEvents.http(scope, @now, 200, 21, '127.0.0.1', 'POST', nil, 1_048_576)
    end
    Logbook.tick
    [1, 7].each do |days|
      row = Logbook.history(@admin, days: days, now: @now).last
      assert_equal [3, 63, 1_048_576], row.values_at(:requests, :bytes, :received)
    end
  end

  def test_summary_restarts_rotation_late_writes_and_manager_scope
    rows = [line, line(502), line(401), line(301, scope: @other), line(404, scope: 'admin')]
    File.write(Logbook.active, rows.join + '{"partial":')
    2.times { @meter.tick(now:@now); Logbook.tick }
    summary = Logbook.history(@manager, now: @now)
    assert_equal 24, summary.size
    assert_equal [3, 1, 1, 126, 300], summary.last.values_at(*Logbook::STATS)
    assert_equal 4, Logbook.history(@admin, now: @now).last[:requests]
    assert_equal 7, Logbook.history(@manager, days: 7, now: @now).size

    archive = "#{Logbook.directory}/access-20261221T010203-c0ffee000000.log"
    File.rename(Logbook.active, archive)
    File.write(Logbook.active, line(403))
    File.open(archive, 'a') { |io| io.write("true}\n" + line(404)) }
    @meter.tick(now:@now)
    Logbook.tick
    assert_equal [5, 3, 1, 210, 500], Logbook.history(@manager, now: @now).last.values_at(*Logbook::STATS)
    assert_equal 5, Access.recent_log('access', @manager).size
    assert_empty Access.recent_log('access', @manager, scope: @other)
    Store.save('hosts', @host.merge('manager_ids' => []))
    assert_equal 0, Logbook.history(@manager, now: @now).last[:requests]
    assert_empty Access.recent_log('access', @manager)
  end

  def test_projection_suppresses_legacy_fields_untrusted_methods_and_other_names
    File.write(Logbook.active, line.sub('GET', 'private') + line(200, scope: 'secret'))
    @meter.tick(now:@now)
    records = Access.recent_log('access', @admin)
    assert_equal 1, records.size
    refute_match(/private|token|secret/, records.to_s)
    assert_equal 'OTHER', records.first['method']
    Store.save('audit', 'scope' => @scope, 'actor' => 'private', 'action' => 'Updated', 'detail' => 'secret')
    Store.save('audit', 'scope' => @other, 'actor' => 'private', 'action' => 'Created')
    events = Access.recent_log('audit', @manager)
    assert_equal 1, events.size
    refute_match(/private|secret/, events.to_s)
    assert_equal 'Updated', events.first['action']
  end

  def test_angie_method_whitelist_anonymous_traffic_and_hour_rollover
    ip = '2001:db8:0:1:1234:5678:ab12:cd34'
    hour = @now / 3600 * 3600
    line = %Q({"scope":"#{@scope}","ip":"#{ip}","time":"#{hour}.123","method":"GET","bytes":25,"duration":0.001,"status":404}\n)
    File.write(Logbook.active, line.sub('GET','HIDDEN') + line.gsub(ip,'').sub('GET','') +
                               line.sub(hour.to_s, (hour-1).to_s) + line.sub(ip, 'invalid private data'))
    @meter.tick(now:@now)
    assert_equal %w[GET OTHER], RamEvents.recent.map { |row| row['method'] }
    assert_equal ip, RamEvents.recent.first['ip']
    refute_match(/HIDDEN|private/, RamEvents.recent.inspect)
    Logbook.tick
    assert_equal [1, 3], Logbook.history(@admin, now:@now).last(2).map { |r| r[:requests] }
    RamEvents.logging = false
    File.open(Logbook.active, 'a') { |io| io.write(line) }
    @meter.tick(now:@now)
    Logbook.tick
    assert_equal 2, RamEvents.recent.size
    assert_equal 5, @meter.totals[:requests]
    assert_equal 125, Store.db[:http_hours].sum(:bytes)
    refute_includes Store.db[:http_hours].all.inspect, ip
  end

  def test_hourly_upserts_across_batch_boundary
    RamEvents.logging = false
    [404, 502].each do |status|
      129.times do |i|
        RamEvents.record({'scope'=>"hosts:#{i+1}", 'status'=>status, 'bytes'=>i, 'ip'=>'192.0.2.1'}, @now)
      end
      RamEvents.flush
    end
    rows = Store.db[:http_hours].all
    assert_equal 129, rows.size
    rows.each do |row|
      index = row[:scope].delete_prefix('hosts:').to_i - 1
      assert_equal [2,1,1,2*index,0], row.values_at(*Logbook::STATS)
    end
    assert_empty RamEvents.recent
    refute_includes rows.inspect, '192.0.2.1'
  end

  def access_files = Dir[File.join(@tmp, 'logs', '{hosts,streams,legacy}', '**', '*.log')]
  def line_count = access_files.sum { |path| File.foreach(path).count }

  def test_archive_is_controlled_only_by_the_service_and_never_backfills
    settings = Store.settings.merge('access_log' => true)
    service = Store.save('hosts', @host.merge('access_log' => true, 'persist_access_log' => false))
    Store.save('hosts', Store.get('hosts', @other.split(':').last).merge('persist_access_log'=>false))
    [nil, true, false].each do |legacy|
      Store.save('settings', settings.merge('persist_access_log' => legacy))
      Logbook.refresh_servers
      RamEvents.record(JSON.parse(line), @now + 5)
      AccessArchive.flush
      assert_empty access_files
      refute Store.db.table_exists?(:access_events)
    end
    assert_equal 3, RamEvents.recent.size
    assert_empty Logbook.text('access', @manager)
    Store.save('hosts', service.merge('persist_access_log' => true))
    Logbook.refresh_servers
    at = Time.now.to_i + 2
    # The first line arrived before opt-in and was still in the raw log.
    File.write(Logbook.active, line(at: @now) + line(at: at).sub('GET', 'SECRET') +
                               [@other, 'admin', 'default'].map { |scope| line(scope: scope, at: at) }.join)
    @meter.tick(now: at)
    AccessArchive.flush
    assert_equal 3, @meter.totals[:requests]
    assert_equal 1, line_count
    path = access_files.first
    assert_equal 0o600, File.stat(path).mode & 0o777
    assert_equal "#{Time.at(at).utc.iso8601} Managed ZZ 192.0.2.1 OTHER 200 42\n", File.read(path)
    assert_equal 1, Logbook.text('access', @manager).size
    refute Store.db.table_exists?(:access_events)
    Store.save('hosts', service.merge('persist_access_log' => false))
    Logbook.refresh_servers
    RamEvents.record(JSON.parse(line), at + 1)
    AccessArchive.flush
    assert_equal 1, line_count
  end

  def test_original_file_lines_are_scoped_and_legacy_files_still_work
    AccessArchive.configure([@scope, @other], startup: true)
    url = 'https://example.test:8443/' + 'a' * 900
    [@scope, @other].each do |scope|
      RamEvents.record(JSON.parse(line(scope: scope)).merge('url'=>url), @now)
    end
    AccessArchive.flush
    assert_equal 2, access_files.size
    path = access_files.find { |name| name.include?("/hosts/Managed-##{@host['id']}/Managed-##{@host['id']}-") }
    raw = File.read(path)
    assert_equal "#{Time.at(@now).utc.iso8601} Managed ZZ 192.0.2.1 GET 200 42 #{url}\n", raw
    File.write(path, raw * 100 + raw.sub('Managed', 'Unassigned'))
    assert_equal raw * 100, Logbook.text('access', @manager, scope: @scope).map(&:last).join
    assert_equal 101, Logbook.text('access', @admin).size
    legacy = raw.sub(" #{url}", '').sub('Managed', @scope).sub('ZZ ', '')
    Dir.mkdir(File.join(@tmp, 'logs', 'legacy'), 0o700)
    File.write(File.join(@tmp, 'logs', 'legacy', "#{raw[0,10]}.log"), legacy, perm: 0o600)
    assert_equal legacy + raw * 100, Logbook.text('access', @manager, scope: @scope).map(&:last).join
    %w[https://name:secret@example.test/ https://example.test/?key=x https://example.test/.well-known/acme-challenge/secret].each do |bad|
      assert_nil AccessArchive.safe_url(bad)
    end
    AccessArchive.prune(@now + 86_400)
    assert_empty access_files
  end

  def test_new_url_policies_never_change_existing_log_lines_or_history
    Logbook.refresh_servers(startup:true)
    url = 'https://example.test:8443/ticket/previous'
    event = JSON.parse(line).merge('url'=>url)
    [@now - 86_400, @now].each { |at| RamEvents.record(event, at) }
    AccessArchive.flush
    AccessArchive.rotate
    path = access_files.first
    original = File.read(path)
    older = AccessArchive.history(@manager, [@scope], scope:@scope, ip:'', cursor:'')[:lines]
    assert_includes original, url
    assert_includes older.first, url

    Store.save('settings', Store.settings.merge('access_log_redact_terms'=>['ticket']))
    origin = 'https://example.test:8443'
    expected = []
    {'sanitized'=>origin+'/ticket/[redacted]', 'domain'=>origin, 'allowlist'=>origin, 'disabled'=>nil}.each do |mode, saved|
      Store.save('hosts', @host.merge('access_log_url'=>mode, 'access_log_paths'=>['/allowed']))
      Logbook.refresh_servers
      RamEvents.record(event.merge('url'=>origin+'/ticket/private'), @now)
      expected << saved
    end
    AccessArchive.flush
    assert_equal expected.reverse, RamEvents.recent.first(4).map { |r| r['url'] }
    assert_equal expected.reverse + [url], Access.recent_log('saved_access', @manager).map { |r| r['url'] }
    assert_equal original, File.foreach(path).first
    refute_includes File.read(path), 'private'
    assert_equal [original], Logbook.text('access', @manager, search:'previous').map(&:last)
    assert_equal older, AccessArchive.history(@manager, [@scope], scope:@scope, ip:'', cursor:'')[:lines]
  end

  def test_url_filter_blocks_sensitive_and_encoded_values_from_both_legacy_and_current_events
    Store.save('settings', Store.settings.merge('access_log_redact_terms'=>['ticket.id']))
    Logbook.refresh_servers(startup:true)
    origin = 'https://example.test'
    markers = %w[token password secret session reset invite oauth auth otp challenge passcode code
                 key api-key api_key apikey _sealed _csrf _form verification activate recover totp TiCket.ID]
    Store.stub(:settings, -> { flunk 'URL filtering performed a settings lookup' }) do
      markers.each do |marker|
        prefix = "#{origin}/v1/#{marker}"
        value = "#{prefix}/private/details/code/extra"
        assert_equal "#{prefix}/[redacted]", AccessArchive.safe_url(value, @scope)
        assert_equal "#{prefix}/[redacted]", AccessArchive.safe_url("#{prefix}/[redacted]", @scope)
      end
      %w[/%63ode/private /key%2Fprivate /api/%256bey/private /%2E%2e/private].each do |path|
        assert_equal "#{origin}/[redacted]", AccessArchive.safe_url(origin+path, @scope)
      end
      assert_equal "#{origin}/ticketXid/page", AccessArchive.safe_url("#{origin}/ticketXid/page", @scope)
    end
    malformed = JSON.parse(line).merge('url'=>origin+'/api/key/private')
    @meter.send(:record, JSON.generate(malformed)+"\n", @now)
    AccessArchive.flush
    assert_equal "#{origin}/api/key/[redacted]", RamEvents.recent.first['url']
    refute_includes File.read(access_files.first), 'private'
  end

  def test_url_policy_restricts_new_diagnostic_fields
    Store.save('settings', Store.settings.merge('access_log_redact_terms'=>['ticket']))
    message = 'nginx: [error] upstream timed out, client: 192.0.2.1, server: backend.test, request: "GET /public?k=private HTTP/2.0", upstream: "http://backend.test/ticket/private", subrequest: "/%6bey/private", host: "alias.test", referrer: "https://ref.test/private"'
    %w[sanitized domain allowlist disabled].each do |mode|
      Store.save('hosts', @host.merge('domains'=>['backend.test'], 'access_log_url'=>mode, 'access_log_paths'=>['/public']))
      Logbook.refresh_servers
      Logbook.consume(StringIO.new(message))
    end
    raw = Logbook.text('errors', @admin).map(&:last)
    refute_includes raw.join, 'private'
    sanitized, domain, allowed, disabled = raw
    assert_includes sanitized, 'http://backend.test/ticket/[redacted]'
    assert_includes allowed, 'GET /public HTTP/2.0'
    refute_includes allowed, '/ticket'
    assert_includes domain, 'alias.test'
    refute_includes domain, '/public'
    refute_match(/alias[.]test|ref[.]test|public|ticket/, disabled)
    assert_includes disabled, '192.0.2.1'
  end

  def test_mixed_country_orders_preserve_original_lines_and_ip_filter
    AccessArchive.configure([@scope], startup: true)
    ip = '2001:db8::1'
    RamEvents.record(JSON.parse(line).merge('ip'=>ip), @now)
    AccessArchive.flush
    path = access_files.first
    current = File.read(path)
    assert_includes current, "Managed ZZ #{ip} GET"
    previous = current.sub("ZZ #{ip}", "#{ip} ZZ")
    flagged = current.sub("ZZ #{ip}", "#{ip} 🌐 ZZ")
    mixed = flagged + previous + current
    File.write(path, mixed)
    assert_equal mixed, Logbook.text('access', @manager, ip: ip).map(&:last).join
    assert_empty Logbook.text('access', @manager, ip: 'ZZ')
    assert_equal [ip] * 3, Access.recent_log('saved_access', @manager, ip: ip).map { |r| r['ip'] }
  end

  def test_access_search_matches_stored_fields_in_both_country_orders_and_legacy_lines
    AccessArchive.configure([@scope], startup: true)
    RamEvents.record(JSON.parse(line), @now)
    AccessArchive.flush
    prefix = "#{Time.at(@now).utc.iso8601} Managed"
    first = "#{prefix} DE 192.0.2.1 GET 502 404 upstream https://example.test/Api/main.js\n"
    second = "#{prefix} 192.0.2.2 🇺🇸 US GET 404 503 nginx https://example.test/de/502\n"
    third = "#{prefix} 192.0.2.3 DE GET 200 502\n"
    legacy = "#{Time.at(@now).utc.iso8601} #{@scope} 192.0.2.4 GET 500 42 https://example.test/legacy\n"
    File.write(access_files.first, first + second + third + legacy)
    search = ->(query) { Logbook.text('access', @manager, search: query).map(&:last) }
    %w[5xx 5XX 5**].each { |term| assert_equal [first, legacy], search.call(term) }
    assert_equal [first, third], search.call('de')
    assert_equal [first, second], search.call(' DE  /api 5XX | us 404 ')
    assert_equal [second, third], search.call('US|200')
    assert_equal [first], search.call('502')
    assert_equal [first], search.call('url:js')
    assert_equal [second], search.call('url:502')
    assert_equal [legacy], search.call('legacy 500')
    assert_equal [second, third, legacy], search.call('-API')
    assert_equal [third], search.call('DE -upstream')
    assert_equal [second, third], search.call('-5XX')
    assert_equal [first, legacy], search.call('-us -2**')
    assert_equal [second, third, legacy], search.call('-url:js')
    assert_equal [first, third, legacy], search.call('-url:502')
    assert_equal [first, second], search.call('DE -200 | US -502')
    assert_equal [first, third], search.call('-example | 502')
    assert_equal [first, second, third, legacy], search.call('-.*')
    assert_empty search.call('-GET')
    assert_raises(ArgumentError) { search.call('-') }
    %w[ZZ 503 .* upstream].each { |term| assert_empty search.call(term) }
    assert_empty search.call('US 502 | DE 404')
    assert_raises(ArgumentError) { search.call('a' * 257) }
    assert_raises(ArgumentError) { search.call('US ' * 17) }
  end

  def test_previous_shared_files_move_to_legacy_and_are_checked_per_line
    previous = File.join(@tmp, 'access-logs')
    Dir.mkdir(previous, 0o700)
    day = Time.at(@now).utc.strftime('%F')
    raw = "#{Time.at(@now).utc.iso8601} #{@scope} 192.0.2.1 GET 200 42\n"
    File.write(File.join(previous, "#{day}.log"), raw + raw.sub(@scope, @other), perm: 0o600)
    2.times { Logbook.setup }
    refute File.exist?(previous)
    assert_equal raw, Logbook.text('access', @manager).map(&:last).join
    assert_equal 2, Logbook.text('access', @admin).size
  end

  def test_named_logs_are_exact_private_files_with_daily_rotation
    paths = %w[nginx/unassigned-http nginx/tls-rejected acme/acme nginx/error ruby-management/ruby-management ruby-public/ruby-public
               ruby-relay/ruby-relay changes/changes]
    yesterday = @now - 86_400
    date = Time.at(yesterday).utc.strftime('%F')
    expected = {}
    LogFiles::SOURCES.each do |kind, base|
      assert_includes paths, base
      2.times { LogFiles.write(kind, 'admin  Example · event', at: yesterday) }
      path = File.join(@tmp, 'logs', "#{base}.log")
      expected[kind] = File.read(path)
      assert_equal 2, expected[kind].lines.length
      assert_equal expected[kind], Logbook.text(kind, @admin).map(&:last).join
      File.utime(yesterday, yesterday, path)
    end
    AccessArchive.rotate(now: @now)
    LogFiles::SOURCES.each do |kind, base|
      path = File.join(@tmp, 'logs', "#{base}-#{date}.log.gz")
      assert_equal expected[kind], Zlib::GzipReader.open(path, &:read).force_encoding('UTF-8')
      assert_empty Logbook.text(kind, @admin)
      assert_equal expected[kind], AccessArchive.history(@admin, [], scope:'', ip:'', cursor:'', kind:kind)[:lines].join
      if kind != 'audit'
        assert_raises(Management::Forbidden) do
          AccessArchive.history(@manager, [], scope:'', ip:'', cursor:'', kind:kind)
        end
      end
      LogFiles.write(kind, 'admin  Current')
    end
    AccessArchive.prune(@now)
    assert_empty Dir[File.join(@tmp, 'logs', '*', '*.gz')]
    assert_equal paths.size, Dir[File.join(@tmp, 'logs', '*', '*.log')].size
  end

  def test_changes_keep_service_names_and_filter_by_stable_id
    actor = @admin.merge('username'=>'private')
    Management.audit(actor, 'Reviewed NPM import', @scope)
    Store.save('hosts', @host.merge('name'=>'Renamed  site'))
    Management.audit(actor, 'Updated', @scope)
    stream = Store.save('streams', 'name'=>'Renamed site')
    Management.audit(actor, 'Created', "streams:#{stream['id']}")
    LogFiles.write('audit', "#{@scope}  private  Legacy")
    lines = Logbook.text('audit', @manager).map(&:last).join
    assert_includes lines, "Managed [Host #{@host['id']}]  Another operator"
    refute_includes lines, 'Stream'
    assert_includes File.read(LogFiles.active('audit')), "Renamed site [Stream #{stream['id']}]"
    Proxy.stub(:apply, true) { Management.delete('hosts', @host['id'], actor) }
    lines = Logbook.text('audit', @admin, scope: @scope).map(&:last)
    assert_equal 4, lines.size
    assert_includes lines.join, "Managed [Host #{@host['id']}]  private  Reviewed NPM import"
    assert_includes lines.join, "Renamed site [Host #{@host['id']}]  private  Deleted"
    assert_includes lines.join, "#{@scope}  private  Legacy"
    assert_empty Logbook.text('audit', @manager)
  end

  def test_changes_read_only_committed_file_rows_and_protect_manager_identity
    Store.db.transaction do
      Store.save('audit', 'at'=>@now, 'scope'=>@scope, 'actor'=>'private', 'action'=>'Created')
      raise Sequel::Rollback
    end
    assert_empty Logbook.text('audit', @admin)
    [@other, @scope].each { |scope| Store.save('audit', 'at'=>@now, 'scope'=>scope, 'actor'=>'private', 'action'=>'Updated') }
    assert_equal 2, Logbook.text('audit', @admin).size
    lines = Logbook.text('audit', @manager)
    assert_equal 1, lines.size
    refute_includes lines.to_s, 'private'
    File.unlink(LogFiles.active('audit'))
    assert_empty Logbook.text('audit', @admin)
  end

  def test_load_older_resumes_current_log_before_yesterdays_gzip
    kind = 'ruby_management'
    LogFiles.write(kind, 'start')
    path = LogFiles.active(kind)
    yesterday = Time.at(@now-86_400).utc.strftime('%F')
    archive = path.delete_suffix('.log')+"-#{yesterday}.log.gz"
    Zlib::GzipWriter.open(archive) { |gz| gz.write("archive\n") }
    File.chmod(0o600,archive)
    expected = 1207.times.map { |i| "live #{i}\n" }
    File.write(path,expected.join)
    opts = {scope:'',ip:'',kind:kind}
    page = AccessArchive.live_page(@admin,[],**opts)
    result = page[:lines].map(&:last)
    File.open(path,'a') { |f| f.write("after snapshot\n") }
    [500,207,1].each do |size|
      page = AccessArchive.history(@admin,[],cursor:page[:cursor],**opts)
      assert_equal size,page[:lines].length
      result = page[:lines]+result
    end
    assert_equal ["archive\n"]+expected,result
    assert_nil page[:cursor]
  end

  def test_combined_live_positions_do_not_skip_filtered_service_rows
    AccessArchive.configure([@scope,@other],startup:true)
    row = JSON.parse(line)
    [@scope,@other].each do |scope|
      620.times { |i| RamEvents.record(row.merge('scope'=>scope,'bytes'=>i,'status'=>502),@now) }
    end
    AccessArchive.flush
    opts = {scope:'',ip:'192.0.2.1',kind:'access',search:'5xx'}
    page = AccessArchive.live_page(@admin,[],**opts)
    assert_equal 500,page[:lines].size
    result = page[:lines].map(&:last)
    assert_raises(ArgumentError) { AccessArchive.history(@admin,[],**opts,search:'4xx',cursor:page[:cursor]) }
    assert_raises(ArgumentError) { AccessArchive.history(@manager,[@scope],**opts,cursor:page[:cursor]) }
    2.times do
      page = AccessArchive.history(@admin,[],cursor:page[:cursor],**opts)
      result = page[:lines]+result
    end
    assert_equal 1240,result.size
    assert_equal access_files.flat_map { |path| File.readlines(path) }.sort,result.sort
  end

  def test_gzip_rotation_paging_filters_and_retention
    AccessArchive.configure([@scope, @other], startup: true)
    yesterday = @now - 86_400
    row = JSON.parse(line)
    501.times { |i| RamEvents.record(row.merge('bytes'=>i), yesterday) }
    RamEvents.record(row.merge('scope'=>@other), yesterday)
    AccessArchive.flush
    raw = File.read(access_files.find { |name| name.include?("/hosts/Managed-##{@host['id']}/Managed-##{@host['id']}-") })
    AccessArchive.rotate
    assert_empty access_files
    assert_equal 2, Dir[File.join(@tmp, 'logs', '{hosts,streams,legacy}', '**', '*.log.gz')].size
    assert_empty Logbook.text('access', @manager)
    load_page = ->(cursor, ip = '') { AccessArchive.history(@manager, [@scope], scope: '', ip: ip, cursor: cursor) }
    page = load_page.call('')
    assert_equal 500, page[:lines].length
    assert page[:cursor]
    previous = load_page.call(page[:cursor])
    assert_nil previous[:cursor]
    assert_equal raw, (previous[:lines] + page[:lines]).join
    assert_empty load_page.call('', '203.0.113')[:lines]
    RamEvents.record(row.merge('bytes'=>502), yesterday)
    AccessArchive.flush
    late = load_page.call(page[:cursor])
    assert late[:cursor]
    final = load_page.call(late[:cursor])
    assert_nil final[:cursor]
    assert_match(/ 502\n\z/, final[:lines].join)
    assert_empty AccessArchive.history(@manager, [], scope: '', ip: '', cursor: page[:cursor])[:lines]
    AccessArchive.prune(@now)
    assert_empty Dir[File.join(@tmp, 'logs', '{hosts,streams,legacy}', '**', '*.log.gz')]
  end

  def test_ip_search_across_blocks_and_history_page_boundaries_before_and_after_gzip
    AccessArchive.configure([@scope], startup: true)
    RamEvents.record(JSON.parse(line), @now - 86_400)
    AccessArchive.flush
    path = access_files.first
    miss = File.binread(path)
    ip = '203.0.113.42'
    hit = miss.sub('192.0.2.1', ip)
    # Split the requested IP across a 64 KiB block boundary. The newer
    # block has no other matches and the newest 4 MiB contain none at all.
    block = 65_536
    data = hit * 500
    pad = lambda do |size|
      count, extra = size.divmod(miss.bytesize)
      data << miss * count << "\n" * extra
    end
    pad.call(2 * block - data.bytesize - hit.index(ip) - 5)
    data << hit
    pad.call(3 * block + AccessArchive::MAX_READ - data.bytesize)
    File.binwrite(path, data)
    page = ->(cursor) { AccessArchive.history(@manager, [@scope], scope: @scope, ip: ip, cursor: cursor) }
    2.times do |pass|
      AccessArchive.rotate if pass == 1
      empty = page.call('')
      assert_empty empty[:lines]
      refute_nil empty[:cursor]
      latest = page.call(empty[:cursor])
      assert_equal 500, latest[:lines].length
      refute_nil latest[:cursor]
      first = page.call(latest[:cursor])
      assert_nil first[:cursor]
      assert_equal hit * 501, (first[:lines] + latest[:lines]).join
    end
  end

  def test_saved_host_and_stream_events_obey_current_permissions_and_retention
    Store.save('settings', Store.settings.merge('retention' => 1))
    stream = Store.save('streams', 'name' => 'TCP')
    scope = "streams:#{stream['id']}"
    Logbook.refresh_servers
    at = Time.now.to_i + 2
    RamEvents.record(JSON.parse(line), at)
    RamEvents.push('scope' => scope, 'ip' => '2001:db8::1', 'method' => 'TCP',
                   'at' => at, 'status' => 200, 'bytes' => 0)
    AccessArchive.flush
    Logbook.setup
    assert_empty RamEvents.recent
    assert_equal [scope, @scope], Access.recent_log('saved_access', @admin).map { |row| row['scope'] }
    assert_equal ['TCP'], Access.recent_log('saved_access', @admin, ip: 'db8').map { |row| row['method'] }
    assert_equal [@scope], Access.recent_log('saved_access', @manager).map { |row| row['scope'] }
    assert_empty Logbook.text('saved_access', @manager, scope: scope)
    assert_empty Logbook.text('saved_access', @manager, ip: 'db8')
    Store.save('hosts', @host.merge('manager_ids' => []))
    assert_empty Access.recent_log('saved_access', @manager)
    AccessArchive.prune(Logbook.retention_cutoff(at + 86_401))
    assert_empty Logbook.text('access', @admin)
    AccessArchive.prune(Logbook.retention_cutoff(at + 2 * 86_400))
    assert_empty access_files
  end

  def test_archive_writer_flushes_batches_and_drains_on_shutdown
    Store.save('hosts', @host.merge('persist_access_log' => true))
    Logbook.refresh_servers
    at = Time.now.to_i + 2
    row = JSON.parse(line)
    AccessArchive.start
    begin
      129.times { RamEvents.record(row, at) }
      AccessArchive.schedule
      Timeout.timeout(5) { sleep(0.01) until line_count == 129 }
      AccessArchive::BATCH.times { RamEvents.record(row, at) }
      Timeout.timeout(5) { sleep(0.01) until line_count == 129 + AccessArchive::BATCH }
      RamEvents.record(row.merge('status' => 503), at + 1)
    ensure
      AccessArchive.stop
    end
    assert_equal 130 + AccessArchive::BATCH, line_count
    saved = Access.recent_log('saved_access', @manager)
    assert_equal 500, saved.size
    assert_equal 503, saved.first['status']
  end

  def test_legacy_export_is_repeatable_and_keeps_sign_ins
    Access.attempt(@scope, '192.0.2.4', true)
    2.times do
      Store.db.run('CREATE TABLE access_events(id INTEGER PRIMARY KEY, at INTEGER, scope TEXT, ip TEXT, method TEXT, status INTEGER, bytes INTEGER)')
      Store.db[:access_events].insert(at:@now, scope:@scope, ip:'192.0.2.1', method:'GET', status:200, bytes:42)
      AccessArchive.setup
      refute Store.db.table_exists?(:access_events)
      assert_equal 1, line_count
      assert_equal 1, Logbook.text('access', @manager).size
      assert_equal 1, Access.recent_log('login_logs', @manager).size
    end
  end

  def test_legacy_export_failure_preserves_the_original_table_for_retry
    Store.db.run('CREATE TABLE access_events(id INTEGER PRIMARY KEY, at INTEGER, scope TEXT, ip TEXT, method TEXT, status INTEGER, bytes INTEGER)')
    Store.db[:access_events].insert(at:@now, scope:@scope, ip:'192.0.2.1', method:'GET', status:200, bytes:42)
    File.symlink(@tmp, File.join(@tmp, 'logs'))
    capture_io { AccessArchive.setup }
    assert_equal 1, Store.db[:access_events].count
    assert_empty Dir[File.join(@tmp, '*.log')]
    File.unlink(File.join(@tmp, 'logs'))
    AccessArchive.setup
    refute Store.db.table_exists?(:access_events)
    assert_equal 1, line_count
  end

  def test_log_open_confines_reads_and_creation_to_private_log_directories
    root = LogFiles.root
    LogFiles.directory(root, create: true)
    path = LogFiles.active('audit')
    LogFiles.directory(File.dirname(path), create: true)
    LogFiles.open_log(path, write: true) { |io| io.write('ok') }
    assert_equal 'ok', LogFiles.open_log(path, &:read)
    outside = File.join(Store.data, 'logs-other', 'changes')
    FileUtils.mkdir_p(outside, mode: 0o700)
    target = File.join(outside, 'changes.log')
    [target, "#{root}/../logs-other/changes/changes.log",
     "#{root}/changes/../changes/changes.log", "#{root}/changes/unknown.log"].each do |bad|
      assert_raises(IOError) { LogFiles.open_log(bad, write: true) { flunk } }
    end
    refute File.exist?(target)
    File.write(target, 'private', perm: 0o600)
    File.rename(File.dirname(path), "#{root}/old")
    File.symlink(outside, File.dirname(path))
    assert_raises(IOError) { LogFiles.open_log(path, &:read) }
    assert_raises(IOError) { LogFiles.open_log(path, write: true) { flunk } }
    assert_equal 'private', File.read(target)
    assert_raises(ArgumentError) { LogFiles.access_path(@scope, "example-##{@host['id']}", '../bad') }
  end

  def test_archive_reads_only_complete_lines_and_never_follows_a_symlink
    Store.save('hosts', @host.merge('persist_access_log'=>true))
    Logbook.refresh_servers(startup:true)
    RamEvents.record(JSON.parse(line), @now)
    AccessArchive.flush
    path = access_files.first
    raw = File.read(path)
    File.write(path, raw * 2000 + raw.chomp)
    assert_equal 500, Logbook.text('access', @manager).size
    File.write(path, raw + raw.chomp)
    assert_equal 1, Logbook.text('access', @manager).size
    dest = File.join(@tmp,'unrelated')
    File.rename(path, dest)
    File.symlink(dest, path)
    assert_raises(Errno::ELOOP) { Logbook.text('access', @manager) }
    RamEvents.record(JSON.parse(line), @now)
    capture_io { AccessArchive.flush }
    assert_equal raw + raw.chomp, File.read(dest)
  end

  # Synthetic 24-level IPv4 MMDB with the same test country in all leaves.
  def test_monthly_country_download_and_last_good_file
    template = Feeds::COUNTRY_URL
    assert_equal 'ipdeny', Feeds.country_source(Store.settings)
    country_fixture('AT')
    bytes = File.binread(Feeds.mmdb)
    assert_equal 'paused', Feeds.country_source(Store.settings)
    File.unlink(Feeds.mmdb)
    Store.save('settings', Store.settings.merge('geoip_source'=>'mmdb', 'geoip_url' => template))
    now = Time.utc(2026, 12, 22)
    Time.stub(:now, now) do
      fetch = lambda do |url, limit:|
        assert_equal 'https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz', url
        bytes
      end
      Feeds.stub(:download, fetch) { assert Feeds.refresh_geoip(template) }
      assert_equal Time.utc(2027, 1, 1).to_i, Feeds.source('geoip').get(:refresh_at)
      assert_equal 'AT', Feeds.country('8.8.8.8')
      Feeds.stub(:download, 'invalid') { refute Feeds.refresh_geoip(template) }
      assert_equal bytes, File.binread(Feeds.mmdb)
      assert_equal now.to_i + 21_600, Feeds.source('geoip').get(:refresh_at)
    end
  end

  def country_fixture(code)
    nodes = (1..24).map do |step|
      pointer = [step == 24 ? 40 : step].pack('N').byteslice(1,3)
      pointer * 2
    end.join
    metadata = "\xe4\x4anode_count\xa1\x18\x4brecord_size\xa1\x18\x4aip_version\xa1\x04\x4ddatabase_type\x47Country".b
    record = "\xe1\x47country\xe1\x48iso_code\x42".b + code
    File.binwrite(Feeds.mmdb, nodes + "\0" * 16 + record + "\xab\xcd\xefMaxMind.com".b + metadata)
  end

  def test_policy_reader_detects_country_database_replacement_and_removal
    ip = Access.address('8.42.1.1')
    country_fixture('AT')
    assert_equal 'AT', Feeds.country(ip)
    File.rename(Feeds.mmdb, Feeds.mmdb + '.old')
    country_fixture('DE')
    assert_equal 'DE', Feeds.country(ip)
    File.delete(Feeds.mmdb)
    assert_raises(Access::Unavailable) { Feeds.country(ip) }
    File.binwrite(Feeds.mmdb, 'invalid')
    assert_raises(Access::Unavailable) { Feeds.country(ip) }
  end

  def test_access_log_uses_configured_hostname_and_cached_country_without_counting
    country_fixture('AT')
    counters = Logbook.countries
    counters.check_database
    Store.save('hosts', @host.merge('domains' => ['example.org/sub'], 'persist_access_log' => true))
    Logbook.refresh_servers(startup: true)
    ip = '8.42.1.1'
    2.times { RamEvents.record(JSON.parse(line).merge('ip'=>ip), @now) }
    AccessArchive.flush
    expected = "#{Time.at(@now).utc.iso8601} example.org AT #{ip} GET 200 42\n"
    assert_equal expected * 2, File.read(access_files.first, encoding: 'UTF-8')
    assert_equal expected * 2, Logbook.text('access', @manager, scope: @scope, ip: ip).map(&:last).join
    assert_same counters.access_code(ip), counters.access_code(ip)
    assert_empty counters.snapshot
    assert_equal 'ZZ', counters.access_code('::1')
  end

  def test_upstream_reasons_are_not_policy_blocks
    Store.save('hosts', @host.merge('domains'=>['pair.example'], 'access_log_url'=>'disabled'))
    AccessArchive.configure([@scope], startup: true)
    [[502,'angie'],[504,'angie'],[502,'upstream'],[200,nil]].each do |status,source|
      RamEvents.record(JSON.parse(line).merge('status'=>status,'source'=>source,'scheme'=>'http2-http1.1','bytes'=>0),@now)
    end
    AccessArchive.flush
    %w[upstream_gateway_error upstream_timeout upstream_empty_response].each do |name|
      assert_equal 1, Logbook.text('access', @manager, search:"reason=#{name}").size
    end
    {'upstream SSL certificate verify error: (20:unable to get local issuer certificate)'=>'certificate_untrusted',
     'upstream SSL certificate does not match "test"'=>'certificate_name_mismatch',
     'connect() failed (111: Connection refused) while connecting to upstream'=>'connection_refused',
     'upstream timed out (110: timeout)'=>'timeout'}.each do |message,reason|
      assert_includes AngieDiagnostic.render('error',message,{},nil), "reason=upstream_#{reason}"
    end
    assert_nil AngieDiagnostic.upstream_reason('request: upstream timed out')
  end

  def test_protocol_pairs_allow_exact_and_client_only_searches
    Store.save('hosts', @host.merge('domains'=>['pair.example'], 'access_log_url'=>'disabled'))
    AccessArchive.configure([@scope], startup: true)
    protocols = %w[http3 http3-http1.1 http3-http2 http2-http3]
    protocols.each do |protocol|
      raw = %({"scope":"#{@scope}","ip":"192.0.2.1","time":"#{@now}.000","method":"GET","bytes":42,"duration":0.001,"status":200,"scheme":"#{protocol}"}\n)
      assert_match LiveTraffic::ANGIE_LINE, raw
      @meter.send(:record, raw, @now)
    end
    AccessArchive.flush
    search = ->(query) { Logbook.text('access', @manager, search: query).map { |_, text| text.split[1] } }
    assert_equal protocols.first(3), search.call('http3')
    assert_equal ['http3-http1.1'], search.call('HTTP3-HTTP1.1 200')
    assert_equal ['http2-http3'], search.call('-http3')
    assert_empty search.call('http1.1')
    assert_equal protocols.sort, Access.recent_log('saved_access', @manager).map { |r| r['scheme'] }.sort
  end

  def test_incoming_scheme_precedes_hostname_and_survives_url_suppression
    Store.save('hosts', @host.merge('domains'=>['mail.example.org']))
    AccessArchive.configure([@scope], startup: true)
    stamp = Time.at(@now).utc.iso8601
    raw = %({"scope":"#{@scope}","ip":"10.100.0.254","time":"#{@now}.000","method":"GET","bytes":162,"duration":0.001,"status":301,"url":"https://mail.example.org/","gateway":0,"received":10,"source":"","scheme":"https"}\n)
    assert_match LiveTraffic::ANGIE_LINE, raw
    @meter.send(:record, raw, @now)
    AccessArchive.flush
    expected = "#{stamp} https mail.example.org ZZ 10.100.0.254 GET 301 162 https://mail.example.org/\n"
    assert_equal expected, File.read(access_files.first)
    %w[http2 http3 http1.1 https1.1].each do |transport|
      sample = raw.sub('"scheme":"https"', %("scheme":"#{transport}"))
      assert_match LiveTraffic::ANGIE_LINE, sample
      @meter.send(:record, sample, @now)
      expected << "#{stamp} #{transport} mail.example.org ZZ 10.100.0.254 GET 301 162 https://mail.example.org/\n"
    end
    Store.save('hosts', @host.merge('domains'=>['mail.example.org'], 'access_log_url'=>'disabled'))
    AccessArchive.configure([@scope], startup: true)
    @meter.send(:record, JSON.generate(JSON.parse(line).merge('scheme'=>'http')), @now)
    AccessArchive.flush
    expected << "#{stamp} http mail.example.org ZZ 192.0.2.1 GET 200 42\n"
    assert_equal expected, File.read(access_files.first)
    assert_equal expected, Logbook.text('access', @manager, search:'ZZ 3xx | 200').map(&:last).join
    assert_equal expected.lines.values_at(0,1,3,4,5), Logbook.text('access', @manager, search:'-http3').map(&:last)
    assert_equal expected.lines[2], Logbook.text('access', @manager, search:'HTTP3 ZZ 3xx').map(&:last).join
    %w[http1.1 https1.1 http].each_with_index { |term,i| assert_equal expected.lines[i+3], Logbook.text("access", @manager, search:term).map(&:last).join }
    assert_equal %w[http http1.1 http2 http3 https https1.1], Access.recent_log('saved_access', @manager).map { |r| r['scheme'] }.sort
  end

  def test_acme_sources_survive_without_urls_and_filter_by_field
    Store.save('hosts', @host.merge('domains'=>['acme-ruby'], 'access_log_url'=>'disabled'))
    AccessArchive.configure([@scope], startup: true)
    %w[acme-ruby acme-passthrough acme-missing upstream].zip([200, 404, 404, 500]).each do |source, status|
      raw = %({"scope":"#{@scope}","ip":"192.0.2.1","time":"#{@now}.000","method":"GET","bytes":42,"duration":0.001,"status":#{status},"source":"#{source}","scheme":"http1.1"}\n)
      assert_match LiveTraffic::ANGIE_LINE, raw
      @meter.send(:record, raw, @now)
    end
    AccessArchive.flush
    sources = ->(query) { Logbook.text('access', @manager, search:query).map { |_, text| text.split.last } }
    assert_equal %w[acme-ruby], sources.call('ACME-RUBY 200')
    assert_equal %w[acme-passthrough], sources.call('404 -acme-missing')
    assert_equal %w[acme-ruby acme-missing], sources.call('acme-ruby | acme-missing')
    assert_empty sources.call('acme-ruby 500')
    assert_equal %w[acme-ruby acme-passthrough acme-missing upstream], sources.call('')
    assert_equal sources.call('').reverse, Access.recent_log('saved_access', @manager).map { |r| r['source'] }
  end

  def test_error_source_and_visitor_country_survive_fast_parser_and_archive_filter
    country_fixture('AT')
    Logbook.countries.check_database
    AccessArchive.configure([@scope], startup: true)
    ip = '8.42.1.1'
    url = 'https://example.org/'
    expected = %w[upstream access-denied angie nginx].map do |source|
      raw = %({"scope":"#{@scope}","ip":"#{ip}","time":"#{@now}.000","method":"GET","bytes":14,"duration":0.001,"status":403,"url":"#{url}","gateway":0,"received":10,"source":"#{source}"}\n)
      assert_match LiveTraffic::ANGIE_LINE, raw
      @meter.send(:record, raw, @now)
      "#{Time.at(@now).utc.iso8601} Managed AT #{ip} GET 403 14 #{source} #{url}\n"
    end.join
    AccessArchive.flush
    assert_equal expected, File.read(access_files.first)
    assert_equal expected, Logbook.text('access', @manager, scope: @scope, ip: ip).map(&:last).join
    assert_equal [url] * 4, Access.recent_log('saved_access', @manager, ip: ip).map { |r| r['url'] }
  end

  def test_country_counts_cache_local_lookups_and_refresh_after_database_replacement
    counters = Logbook.countries
    counters.record(:host_4xx, '8.42.1.1')
    assert_equal 1, counters.snapshot.dig('ZZ', :host_4xx)
    country_fixture('AT')
    counters.check_database
    counters.record(:unassigned_http, '8.42.1.1')
    counters.record(:host_5xx, '8.42.1.2')
    assert_equal 1, counters.snapshot.dig('AT', :unassigned_http)
    assert_equal 1, counters.snapshot.dig('AT', :host_5xx)
    old = counters.snapshot
    assert_same old, counters.snapshot
    assert_same counters.metrics(old), counters.metrics(old)
    File.rename(Feeds.mmdb, Feeds.mmdb + '.old')
    country_fixture('DE')
    counters.check_database
    Logbook.consume(StringIO.new("2026/12/22 01:02:03 [info] 24#24: *4 handshake rejected while SSL handshaking, client: 8.42.1.1, server: 0.0.0.0:443\n"))
    assert_equal 1, counters.snapshot.dig('DE', :tls_rejected)
    refute old.key?('DE')
    File.unlink(Feeds.mmdb)
    counters.check_database
    counters.record(:host_4xx, '8.42.1.1')
    assert_equal 2, counters.snapshot.dig('ZZ', :host_4xx)
    refute_includes counters.metrics(counters.snapshot), '8.42.'
  end

  def test_country_cache_respects_database_prefixes_and_rejects_bad_labels
    country_fixture('AT')
    reader = Object.new
    lookup = []
    reader.define_singleton_method(:lookup) do |address|
      lookup << address.to_s
      code, bits = case address.to_s
                   when '8.8.8.1' then ['AT', 25]
                   when '8.8.8.200' then ['DE', 25]
                   when '2001:4860::1' then ['CH', 48]
                   else ['bad"label', 32]
                   end
      [code, bits]
    end
    def reader.close; end
    counters = Logbook.countries
    CountryDatabase.stub(:new, ->(*, **){ reader }) do
      %w[8.8.8.1 8.8.8.200 ::ffff:8.8.8.1 8.8.8.1 2001:4860::1 2001:4860::2 1.1.1.1 127.0.0.1].each do |ip|
        counters.record(:tls_rejected, ip)
      end
    end
    assert_equal({'AT'=>3,'DE'=>1,'CH'=>2,'ZZ'=>2}, counters.snapshot.transform_values { |v| v.fetch(:tls_rejected) })
    assert_equal 'CH', counters.access_code('2001:4860::2')
    assert_equal 1, lookup.count('2001:4860::1')
    refute_includes lookup, '2001:4860::2'
    refute_includes counters.metrics(counters.snapshot), 'bad'
  end

  def test_log_defaults_respect_explicit_and_imported_opt_outs
    legacy = Store.save('hosts', 'name'=>'Imported', 'access_log'=>false)
    console = Store.save('hosts', 'name'=>'Console', 'type'=>'management')
    stream = Store.save('streams', 'name'=>'Private', 'persist_access_log'=>false)
    Logbook.refresh_servers
    [@scope, 'default', 'tls_rejected'].each { |scope| assert AccessArchive.saving?(scope) }
    [legacy, console].each { |host| refute AccessArchive.saving?("hosts:#{host['id']}") }
    refute AccessArchive.saving?("streams:#{stream['id']}")
    Store.save('hosts', legacy.merge('persist_access_log'=>true))
    Store.save('settings', Store.settings.merge('persist_unassigned_http'=>false, 'persist_tls_rejected'=>false))
    Logbook.refresh_servers
    assert AccessArchive.saving?("hosts:#{legacy['id']}")
    refute AccessArchive.saving?('default')
    refute AccessArchive.saving?('tls_rejected')
  end

  def test_network_logs_are_independent_and_admin_only
    reject = <<~LOG
      2026/12/22 01:02:03 [info] 24#24: *4 handshake rejected while SSL handshaking, client: "192.0.2.1", server: "secret.test"
    LOG
    %w[default tls_rejected].each do |kind|
      key = LogFiles::NETWORK_LOGS.fetch(kind).first
      Store.save('settings', Store.settings.merge('persist_unassigned_http'=>false, 'persist_tls_rejected'=>false, key=>true))
      Logbook.refresh_servers(startup:true)
      RamEvents.http('default', @now, 404, 42, '127.0.0.1', 'GET', nil, 0, nil, 'http')
      Logbook.consume(StringIO.new(reject))
      AccessArchive.flush
      assert_equal 1, Logbook.text(kind, @admin).size
      assert_raises(Management::Forbidden) { Logbook.text(kind, @manager) }
    end
    assert_equal 1, Logbook.text('default', @admin).size
    assert_includes File.read(LogFiles.active('default')), 'Z http unassigned-http ZZ 127.0.0.1 GET 404 42'
    assert_match(/ TLS rejected ZZ 192[.]0[.]2[.]1  No matching HTTPS host \(SNI missing or unrecognized\) sni=\/$/, File.read(LogFiles.active('tls_rejected')))
    refute_includes File.read(LogFiles.active('tls_rejected')), 'secret'
  end

  def test_angie_tls_rejection_keeps_only_the_quoted_peer
    Logbook.consume(StringIO.new(<<~LOG))
      2026/12/22 01:02:03 [info] 24#24: *4 handshake rejected while SSL handshaking, client: "[2001:db8::1]", server: "[::]:443"
      2026/12/22 01:02:03 [info] 24#24: *5 handshake rejected while SSL handshaking, client: "private, client: 192.0.2.2, server: secret"
    LOG
    AccessArchive.flush
    lines = Logbook.text('tls_rejected', @admin)
    assert_equal 1, lines.size
    assert_includes lines.first.last, '2001:db8::1'
    refute_match(/private|secret|192[.]0[.]2[.]2/, lines.first.last)
  end

  def test_rejected_sni_is_scoped_to_worker_and_connection
    hello = lambda do |pid, id, name|
      JSON.generate(time:'test', level:'debug', pid:pid, tid:pid, connection:id,
                    src:'ngx_http_request.c', message:%(SSL server name: "#{name}"))
    end
    reject = lambda do |pid, id|
      %(2026/12/22 01:02:03 [info] #{pid}##{pid}: *#{id} handshake rejected while SSL handshaking, client: "192.0.2.1", server: "listener.test")
    end
    Logbook.consume(StringIO.new([
      hello.call(11, 1, 'accepted.test'), hello.call(12, 1, 'Rejected.Test.'),
      reject.call(11, 2), reject.call(12, 1), reject.call(12, 1),
      hello.call(11, 3, "unsafe.test\nprivate"), reject.call(11, 3)
    ].join("\n")))
    AccessArchive.flush
    assert_equal %w[/ rejected.test / /], File.readlines(LogFiles.active('tls_rejected')).map { |line| line.chomp.split('sni=').last }
  end

  def test_only_explicit_tls_rejections_are_counted_by_default
    prefix = '2026/12/22 01:02:03 [info] 24#24: *4 '
    reject = 'handshake rejected while SSL handshaking, client: 192.0.2.1, server: 0.0.0.0:443'
    Logbook.consume(StringIO.new([
      prefix + reject, prefix + reject,
      prefix + 'SSL_do_handshake() failed while SSL handshaking',
      prefix + 'client closed connection while SSL handshaking',
      prefix + 'client sent invalid request: ' + reject
    ].join("\n")))
    Logbook.tick
    assert_equal 2, Logbook.countries.snapshot.dig('ZZ', :tls_rejected)
    assert_empty Store.db[:nginx_errors].all
    assert_empty Logbook.errors(@admin)
  end

  def test_stderr_keeps_diagnostics_without_raw_paths_or_queries
    sensitive = '2026/12/21 01:02:03 [error] 24#24: *4 upstream timed out, request: "GET /private?token=secret"'
    Logbook.consume(StringIO.new(([sensitive] * 2 + ['nginx: [crit] /private/secret.pem', 'secret']).join("\n")))
    Logbook.tick
    assert_empty Access.recent_log('errors', @manager)
    diagnostics = Access.recent_log('errors', @admin)
    assert_equal 3, diagnostics.sum { |event| event['occurrences'] }
    assert_equal 3, File.readlines(LogFiles.active('errors')).size
    assert_equal File.read(LogFiles.active('errors')), Logbook.text('errors', @admin).map(&:last).join
    assert_includes diagnostics.map { |r| r['category'] }, 'Upstream timeout'
    refute_match(/private|secret|token/, File.read(LogFiles.active('errors')))
    Logbook.consume(StringIO.new(sensitive))
    2.times { @meter.tick(now:@now); Logbook.tick }
    assert_equal 4, Logbook.errors(@admin).sum { |event| event['occurrences'] }
  end

  def test_diagnostics_retain_angie_and_legacy_context
    Store.save('hosts', @host.merge('domains'=>['backend.test']))
    Logbook.refresh_servers
    prefix = 'angie: [error] connect() failed (111: Connection refused) while connecting to upstream'
    Logbook.consume(StringIO.new(prefix + ', client: 192.0.2.1, server: backend.test, request: "GET /?secret=yes"' + "\nnginx: [warn] failed, server: unknown.test, request: secret"))
    Logbook.tick
    row = Logbook.errors(@admin).find { |e| e['severity'] == 'error' }
    assert_equal @scope, row['scope']
    assert_equal 'Connection refused', row['detail']
    assert_equal 'Connecting to upstream', row['phase']
    assert_includes row['hint'], 'port'
    assert_includes row['diagnostic'], prefix + ', client: 192.0.2.1, server: backend.test'
    assert_includes Logbook.errors(@admin).first['diagnostic'], 'failed, server: unknown.test'
    refute_match(/secret/, File.read(LogFiles.active('errors')))
  end

  def test_header_hash_and_empty_uri_have_specific_diagnostics
    Logbook.consume(StringIO.new(<<~LOG))
      2026/12/23 17:27:24 [warn] 16#16: could not build optimal proxy_headers_hash, you should increase either proxy_headers_hash_max_size: 512 or proxy_headers_hash_bucket_size: 64
      2026/12/23 17:29:12 [error] 20#20: *68 empty URI in redirect to named location "@generic_error" while reading client request line, client: 192.0.2.45
    LOG
    warning, error = Logbook.text('errors', @admin).map(&:last)
    assert_includes warning, 'Proxy header hash'
    assert_includes warning, 'Check proxy_headers_hash_max_size'
    assert_includes error, 'Empty request URI'
    assert_includes error, 'Reading client request'
    assert_includes error, 'Check the error_page handler'
  end

  def test_unknown_diagnostics_retain_each_worker_connection_and_native_message
    Logbook.consume(StringIO.new(<<~LOG))
      2026/12/23 09:15:07 [error] 20#21: *146 unexpected condition (22: Invalid argument) while reading client request headers, client: 192.0.2.45, server: 0.0.0.0:443
      2026/12/23 10:36:03 [warn] 25#25: protocol options redefined for 0.0.0.0:443 in /data/nginx/nginx.conf:479
      2026/12/23 10:36:03 [warn] 26#26: protocol options redefined for [::]:443 in /data/nginx/nginx.conf:480
    LOG
    lines = Logbook.text('errors', @admin).map(&:last)
    assert_equal 3, lines.length
    assert_includes lines[0], 'Reading client request'
    assert_includes lines[0], '20#21: *146 unexpected condition (22: Invalid argument) while reading client request headers, client: 192.0.2.45, server: 0.0.0.0:443'
    assert_includes lines[1], '25#25: protocol options redefined for 0.0.0.0:443 in nginx.conf:479'
    assert_includes lines[2], '26#26: protocol options redefined for [::]:443 in nginx.conf:480'
    assert_raises(Management::Forbidden) { Logbook.text('errors', @manager) }
  end

  def test_error_context_obeys_persistence_and_filters_sensitive_fields
    host = @host.merge('domains'=>['backend.test'])
    message = '2026/12/24 00:24:37 [error] 432#432: *2 upstream timed out, client: "2001:db8::1", server: "backend.test", request_line: "GET /photos?key=hidden HTTP/2.0", upstream: "http://192.0.2.2:8080/images?key=hidden", host: "backend.test", referrer: "https://example.test/hidden"'
    [true, false].each do |enabled|
      Store.save('hosts', host.merge('persist_access_log'=>enabled))
      Logbook.refresh_servers
      Logbook.consume(StringIO.new(message))
    end
    saved, limited = Logbook.text('errors', @admin).map(&:last)
    assert_includes saved, 'client: 2001:db8::1'
    assert_includes saved, 'request: GET /photos HTTP/2.0'
    assert_includes saved, 'upstream: http://192.0.2.2:8080/images'
    assert_includes saved, 'referrer: https://example.test'
    assert_includes limited, 'upstream: http://192.0.2.2:8080'
    refute_match(/photos|2001:db8|images|example\.test/, limited)
    refute_match(/hidden|key=/, saved + limited)
  end

  def test_diagnostic_header_material_is_never_saved_and_older_lines_still_parse
    LogFiles.write('errors', 'warn  -  Buffering  -  -  Old hint')
    Logbook.consume(StringIO.new(<<~LOG))
      nginx: [error] client sent too long header line: "Cookie: hidden" while reading client request headers, client: 192.0.2.1
      angie: [error] client sent invalid header: "Authorization: Bearer hidden", request_line: "GET /login HTTP/1.1"
      nginx: [warn] upstream failed, request: "GET /.well-known/acme-challenge/hidden HTTP/1.1", upstream: "http://user:hidden@backend.test/"
      nginx: [warn] upstream failed, request: "GET /_access/hidden HTTP/1.1", host: "backend.test"
    LOG
    rows = Logbook.errors(@admin)
    assert_equal 5, rows.length
    assert_nil rows.last['diagnostic']
    assert_equal 'Old hint', rows.last['hint']
    raw = File.read(LogFiles.active('errors'))
    assert_includes raw, '[redacted]'
    refute_match(/hidden|Cookie|Authorization|Bearer|acme-challenge|_access|login/i, raw)
  end

  def test_long_diagnostic_reaches_the_log_view_as_one_line
    Logbook.consume(StringIO.new("nginx: [warn] failure " + 'buffer ' * 360 + "(22: Invalid argument)\n"))
    lines = Logbook.text('errors', @admin)
    assert_equal 1, lines.size
    assert_includes lines.first.last, '(22: Invalid argument)'
    assert_equal File.read(LogFiles.active('errors')), lines.first.last
  end

  def test_oversized_diagnostic_has_one_record_and_preserves_the_next_warning
    large = 'nginx: [error] diagnostic '.ljust(Logbook::DIAGNOSTIC_LIMIT, 'x')
    Logbook.consume(StringIO.new(large + "nginx: [error] continuation\n" +
      "nginx: [warn] conflicting server name \"example.test\" on 0.0.0.0:80, ignored\n"))
    lines = Logbook.text('errors', @admin).map(&:last)
    assert_equal 2, lines.size
    assert lines.first.end_with?(" [truncated]\n")
    assert_includes lines.last, 'conflicting server name "example.test" on 0.0.0.0:80'
  end

  def test_size_errors_preserve_configured_names_across_renames_without_database_queries
    message = "nginx: [error] client intended to send too large body: 2000000 bytes, server: uploads.test, request: private\n"
    ['File  server', 'New uploads'].each do |name|
      Store.save('hosts', @host.merge('name'=>name, 'domains'=>['uploads.test/path']))
      Logbook.refresh_servers
      Store.stub(:get, ->(*) { flunk 'Diagnostic performed a record lookup' }) do
        Logbook.consume(StringIO.new(message))
      end
    end
    lines = Logbook.text('errors', @admin).map(&:last)
    ['File server', 'New uploads'].each_with_index do |name, index|
      assert_includes lines[index], "  error  #{name} [Host #{@host['id']}]  Request exceeds size limit  Body larger than client_max_body_size"
    end
    assert_includes lines.join, '2000000 bytes, server: uploads.test'
    refute_match(/private/, lines.join)
    assert_equal [@scope, @scope], Logbook.errors(@admin).map { |row| row['scope'] }
  end

  def test_upstream_socket_diagnostics_distinguish_the_management_process_without_storing_paths
    Logbook.consume(StringIO.new(<<~LOG))
      nginx: [crit] connect() to unix:#{Store.data}/run/management.sock failed (2: No such file or directory) while connecting to upstream
      nginx: [error] connect() to unix:#{Store.data}/run/app.sock failed (111: Connection refused) while connecting to upstream
      nginx: [warn] connect() to unix:#{Store.data}/run/checks.sock failed (2: No such file or directory) while connecting to upstream
      nginx: [crit] connect() to unix:#{Store.data}/run/public.sock failed (2: No such file or directory) while connecting to upstream
      nginx: [crit] connect() to unix:/private/other.sock failed (2: No such file or directory) while connecting to upstream
      nginx: [error] connect() to 192.0.2.1:8080 failed (111: Connection refused) while connecting to upstream, request: "GET unix:#{Store.data}/run/app.sock"
    LOG
    Logbook.tick
    rows = Logbook.errors(@admin)
    assert_equal 3, rows.count { |row| row['category'] == 'Ruby-Management unavailable' }
    assert_equal 1, rows.count { |row| row['category'] == 'Ruby-Public unavailable' }
    assert_equal 1, rows.count { |row| row['category'] == 'Upstream socket unavailable' }
    assert_equal 1, rows.count { |row| row['category'] == 'Upstream unavailable' }
    assert_includes File.read(LogFiles.active('errors')), '192.0.2.1:8080'
    refute_match(/private|(?:management|public|checks|app)[.]sock|other[.]sock/, File.read(LogFiles.active('errors')))
  end

  def test_diagnostic_cache_never_shares_service_or_severity_between_lines
    Store.save('hosts', @host.merge('domains'=>['backend.test']))
    Logbook.refresh_servers
    messages = <<~LOG
      2026/12/22 11:10:01 [warn] 12#12: *17 upstream timed out, server: backend.test, request: "GET /private"
      2026/12/22 11:10:02 [error] 23#23: *19 upstream timed out, server: other.test, request: "GET /token"
    LOG
    calls = 0
    classifier = Logbook.method(:classify)
    Logbook.stub(:classify, ->(text) { calls += 1; classifier.call(text) }) do
      Logbook.consume(StringIO.new(messages))
    end
    assert_equal 1, calls
    Logbook.tick
    rows = Logbook.errors(@admin).to_h { |row| [row['severity'], row] }
    assert_equal @scope, rows.fetch('warn')['scope']
    refute_equal @scope, rows.fetch('error')['scope']
    assert_equal ['Upstream timeout'], rows.values.map { |row| row['category'] }.uniq
    assert_includes rows.fetch('warn')['diagnostic'], '12#12: *17 upstream timed out, server: backend.test'
    assert_includes rows.fetch('error')['diagnostic'], '23#23: *19 upstream timed out, server: other.test'
    refute_match(/private|token/, rows.to_s)
  end

  def test_buffering_and_worker_warning_are_not_backend_or_capacity_failures
    Logbook.consume(StringIO.new(<<~LOG))
      nginx: [warn] an upstream response is buffered to a temporary file /tmp/secret while reading upstream, request: private
      nginx: [warn] 2048 worker_connections exceed open file resource limit: 1024
      nginx: [alert] 2048 worker_connections are not enough
    LOG
    Logbook.tick
    rows = Logbook.errors(@admin).to_h { |row| [row['category'], row] }
    assert_equal 'Reading response body', rows.fetch('Buffering')['phase']
    assert_equal 'worker_connections 2048 exceeds nofile 1024', rows.fetch('Open-file configuration')['detail']
    assert_equal 'Worker connection limit reached', rows.fetch('Connection capacity')['detail']
    refute_match(/secret|private/, rows.to_s)
  end

  def test_geoip_refresh_does_not_slow_history_flushes
    checks = flushes = 0
    Logbook.countries.stub(:check_database, -> { checks += 1 }) do
      RamEvents.stub(:flush, -> { flushes += 1 }) do
        [0, 60, 120, 180, 240, 299].each { |offset| Logbook.tick(now: @now + offset) }
        assert_equal 1, checks
        Logbook.tick(now: @now + 300)
        assert_equal 2, checks
        assert_equal 7, flushes
      end
    end
  end

  def test_saved_log_interval_survives_default_change
    assert_equal 30, Logbook.log_interval
    Store.save('settings', Store.settings.merge('log_interval' => 15))
    Logbook.setup
    assert_equal 15, Logbook.log_interval
  end

  def test_retention_and_unmanaged_files
    Store.save('settings', Store.settings.merge('retention' => 1))
    File.write(Logbook.active,line)
    @meter.tick(now:@now)
    Logbook.consume(StringIO.new('nginx: [warn] failed'))
    Logbook.tick
    assert_equal 1, Store.db[:http_hours].count
    Logbook.retention(now: @now + 90_000)
    assert_empty Store.db[:http_hours].all
    assert_empty Store.db[:nginx_errors].all
    assert_equal 1, RamEvents.recent.size
    RamEvents.reset
    assert_empty RamEvents.recent
  end

  def test_real_angie_reopens_after_rotation
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    port = TCPServer.open('127.0.0.1', 0) { |s| s.addr[1] }
    config = File.join(Logbook.directory, 'rotation.conf')
    File.write(config, <<~ANGIE)
      # Match the container worker identity when reopening the private log.
      #{'user root root;' if Process.euid.zero? && ENV['YSNP_CONTAINER'] == '1'}
      worker_processes 1;
      pid worker.pid;
      error_log stderr warn;
      events {}
      http {
        client_body_temp_path body;
        proxy_temp_path proxy;
        fastcgi_temp_path fastcgi;
        uwsgi_temp_path uwsgi;
        scgi_temp_path scgi;
        log_format safe escape=json '{"scope":"#{@scope}","ip":"$remote_addr","time":"$time_iso8601","bytes":$body_bytes_sent,"method":"$request_method","status":$status}';
        access_log access.log safe;
        server {
          listen 127.0.0.1:#{port};
          location / { return 200 "test"; }
        }
      }
    ANGIE
    pid = spawn('angie', '-e', 'stderr', '-p', Logbook.directory, '-c', config, '-g', 'daemon off;')
    Timeout.timeout(8) do
      http = Net::HTTP.new('127.0.0.1', port, nil)
      loop do
        begin
          raise unless http.get('/').code == '200'
          break
        rescue Errno::ECONNREFUSED
          sleep(0.02)
        end
      end
      sleep(0.01) until File.size?(Logbook.active)
      @meter.tick(now:Time.now.to_i)
      RamEvents.rotate(pid, @now + 86_400)
      sleep(0.01) until File.exist?(Logbook.active)
      refute File.exist?(Logbook.active+'.old')
      assert_equal '200', http.get('/').code
      sleep(0.01) until File.size?(Logbook.active)
      @meter.tick(now:Time.now.to_i)
      Logbook.tick
      assert_equal 2, Logbook.history(@manager).sum { |row| row[:requests] }
    end
  ensure
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end
end
