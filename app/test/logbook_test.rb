# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/access'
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
                  bytes: 42, method: 'GET', uri: '/private', host: 'token.example') + "\n"
  end

  def test_summary_restarts_rotation_late_writes_and_manager_scope
    rows = [line, line(502), line(401), line(301, scope: @other), line(404, scope: 'admin')]
    File.write(Logbook.active, rows.join + '{"partial":')
    2.times { @meter.tick(now:@now); Logbook.tick }
    summary = Logbook.history(@manager, now: @now)
    assert_equal 24, summary.size
    assert_equal [3, 1, 1, 126], summary.last.values_at(*Logbook::STATS)
    assert_equal 4, Logbook.history(@admin, now: @now).last[:requests]
    assert_equal 7, Logbook.history(@manager, days: 7, now: @now).size

    archive = "#{Logbook.directory}/access-20261221T010203-c0ffee000000.log"
    File.rename(Logbook.active, archive)
    File.write(Logbook.active, line(403))
    File.open(archive, 'a') { |io| io.write("true}\n" + line(404)) }
    @meter.tick(now:@now)
    Logbook.tick
    assert_equal [5, 3, 1, 210], Logbook.history(@manager, now: @now).last.values_at(*Logbook::STATS)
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

  def test_nginx_method_whitelist_anonymous_traffic_and_hour_rollover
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
      assert_equal [2,1,1,2*index], row.values_at(*Logbook::STATS)
    end
    assert_empty RamEvents.recent
    refute_includes rows.inspect, '192.0.2.1'
  end

  def test_stderr_uses_fixed_labels_and_no_raw_messages
    sensitive = '2026/12/21 01:02:03 [error] 24#24: *4 upstream timed out, request: "GET /private?token=secret"'
    Logbook.consume(StringIO.new(([sensitive] * 2 + ['nginx: [crit] /private/secret.pem', 'secret']).join("\n")))
    Logbook.tick
    assert_empty Access.recent_log('errors', @manager)
    diagnostics = Access.recent_log('errors', @admin)
    assert_equal 3, diagnostics.sum { |event| event['occurrences'] }
    assert_includes diagnostics.map { |r| r['category'] }, 'Upstream timeout'
    refute_match(/private|secret|token/, Store.db[:nginx_errors].all.to_s)
    Logbook.consume(StringIO.new(sensitive))
    2.times { @meter.tick(now:@now); Logbook.tick }
    assert_equal 4, Logbook.errors(@admin).sum { |event| event['occurrences'] }
  end

  def test_diagnostics_only_keep_known_service_and_fixed_terms
    Store.save('hosts', @host.merge('domains'=>['backend.test']))
    Logbook.refresh_servers
    prefix = 'nginx: [error] connect() failed (111: Connection refused) while connecting to upstream'
    Logbook.consume(StringIO.new(prefix + ', client: 192.0.2.1, server: backend.test, request: "GET /?secret=yes"' + "\nnginx: [warn] failed, server: unknown.test, request: secret"))
    Logbook.tick
    row = Logbook.errors(@admin).find { |e| e['severity'] == 'error' }
    assert_equal @scope, row['scope']
    assert_equal 'Connection refused', row['detail']
    assert_equal 'Connecting to upstream', row['phase']
    assert_includes row['hint'], 'port'
    refute_match(/secret|192\.0|backend\.test|unknown\.test/, Store.db[:nginx_errors].all.to_s)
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
    refute_match(/private|token|backend\.test|other\.test/, rows.to_s)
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

  def test_retention_and_unmanaged_files
    Store.save('settings', Store.settings.merge('retention' => 1))
    File.write(Logbook.active,line)
    @meter.tick(now:@now)
    Logbook.consume(StringIO.new('nginx: [warn] failed'))
    Logbook.tick
    assert_equal 1, Store.db[:http_hours].count
    Logbook.tick(now: @now + 90_000)
    assert_empty Store.db[:http_hours].all
    assert_empty Store.db[:nginx_errors].all
    assert_equal 1, RamEvents.recent.size
    RamEvents.reset
    assert_empty RamEvents.recent
  end

  def test_real_nginx_reopens_after_rotation
    skip 'nginx required' unless system('nginx', '-v', out: File::NULL, err: File::NULL)
    port = TCPServer.open('127.0.0.1', 0) { |s| s.addr[1] }
    config = File.join(Logbook.directory, 'rotation.conf')
    File.write(config, <<~NGINX)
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
    NGINX
    pid = spawn('nginx', '-e', 'stderr', '-p', Logbook.directory, '-c', config, '-g', 'daemon off;')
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
