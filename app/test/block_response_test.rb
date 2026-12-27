# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative 'portal_client'
require 'puma'
require 'timeout'
require 'uri'

# A 444 must be an empty connection on the wire, never an HTTP 444 reply.
# Read Angie's own access log so that the tests cover internal redirects too.
class BlockResponseTest < GateTest
  include PortalClient
  PORTS = %w[NRG_STATUS_PORT NRG_HTTP_PORT NRG_HTTPS_PORT NRG_ADMIN_PORT NRG_METRICS_PORT].freeze
  ENV_KEYS = (PORTS + %w[NRG_PUMA_PORT NRG_IPV6]).freeze
  LOOPBACK = '127.0.0.1'

  def setup
    @old_env = ENV.to_h.slice(*ENV_KEYS)
    super
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    Gate.setup
    ENV['NRG_IPV6'] = '0'
    reserved = PORTS.map { TCPServer.new(LOOPBACK, 0) }
    PORTS.zip(reserved).each { |key, socket| ENV[key] = socket.local_address.ip_port.to_s }
    start_public
    @puma = Puma::Server.new(App.new, nil, min_threads:0, max_threads:2)
    @puma.add_tcp_listener(LOOPBACK, 0)
    ENV['NRG_PUMA_PORT'] = @puma.connected_ports.first.to_s
    @puma.run
    @target = TCPServer.new(LOOPBACK, 0)
    @requests = Queue.new
    @request_headers = Queue.new
    @backend = Thread.new do
      loop do
        peer = @target.accept
        raw = peer.gets("\r\n\r\n")
        request = raw.lines.first
        @request_headers << raw
        @requests << request
        # A regular upstream cannot supply the private policy decision.
        status = case request.split(' ')[1]
                 when '/bad-request' then '400 Bad Request'
                 when '/backend-502' then '502 Bad Gateway'
                 when '/availability' then '200 OK'
                 else '403 Forbidden'
                 end
        peer.write("HTTP/1.1 #{status}\r\nX-Gate-Block: global_block\r\nServer: Angie\r\nX-Angie-Version: test\r\nX-Nginx: test\r\nX-Nginx-Version: test\r\nContent-Length: 8\r\nConnection: close\r\n\r\nUpstream")
      ensure
        peer&.close
      end
    end
    @scopes = {'admin'=>'admin', 'metrics'=>'metrics'}
    @events = []
    @list = Store.save('lists', 'name'=>'Local', 'type'=>'ip', 'enabled'=>true, 'entries'=>[LOOPBACK]).fetch('id')
    Feeds.update('cloudflare', ['192.0.2.0/24'], 3600)
    host('deny', 'deny_ids'=>[@list])
    host('upgrade', 'force_ssl'=>true, 'default_rule'=>'deny',
         'locations'=>[{'path'=>'/public', 'target'=>LOOPBACK, 'port'=>@target.addr[1], 'access'=>{'login'=>'none'}}])
    host('locked')
    Store.save('locks', 'scope'=>@scopes.fetch('locked'), 'type'=>'hard', 'rule'=>LOOPBACK)
    host('edge', 'cloudflare_only'=>true)
    host('restricted', 'default_rule'=>'deny')
    host('gui', 'login'=>'gui')
    Store.save('locks', 'scope'=>@scopes.fetch('gui'), 'type'=>'soft', 'rule'=>LOOPBACK)
    host('basic', 'login'=>'basic')
    host('blocked', 'login'=>'gui', 'deny_ids'=>[@list])
    host('app', 'acme_passthrough'=>true, 'acme_port'=>@target.addr[1],
         'locations'=>[{'path'=>'/private', 'target'=>LOOPBACK, 'port'=>@target.addr[1],
                        'access'=>{'login'=>'none', 'deny_ids'=>[@list]}}])
    stream = Store.save('streams', 'enabled'=>true, 'login'=>'gui', 'auth_domain'=>'stream.test',
                        'incoming_port'=>TCPServer.open(LOOPBACK, 0) { |s| s.addr[1] }, 'tcp'=>true,
                        'target'=>LOOPBACK, 'port'=>@target.addr[1], 'deny_ids'=>[@list])
    @scopes['stream'] = "streams:#{stream['id']}"
  ensure
    reserved&.each(&:close)
  end

  def teardown
    @backend&.kill&.join
    @target&.close
    @puma&.stop(true)
    ENV_KEYS.each { |key| ENV[key] = @old_env[key] }
    super
  end

  def host(name, options = {})
    row = Store.save('hosts', {'enabled'=>true, 'domains'=>["#{name}.test"], 'type'=>'proxy',
                               'login'=>'none', 'target'=>LOOPBACK, 'port'=>@target.addr[1]}.merge(options))
    @scopes[name] = "hosts:#{row['id']}"
  end

  def exchange(name, path, sni, connection: 'close', version: '1.1', method: 'GET', headers: {})
    port = case name
           when 'admin' then Proxy.admin_port
           when 'metrics' then Proxy.metrics_port
           else sni ? Proxy.https_port : Proxy.http_port
           end
    Socket.tcp(LOOPBACK, port) do |socket|
      io = socket
      if sni
        # A silent TLS close may omit close_notify. Check all application
        # bytes rather than accepting a failed handshake as a valid denial.
        context = OpenSSL::SSL::SSLContext.new
        context.options |= OpenSSL::SSL::OP_IGNORE_UNEXPECTED_EOF
        io = OpenSSL::SSL::SSLSocket.new(socket, context)
        io.hostname = "#{sni}.test"
        io.connect
      end
      io.write("#{method} #{path} HTTP/#{version}\r\nHost: #{name}.test\r\nConnection: #{connection}\r\n#{headers.map { |key,value| "#{key}: #{value}\r\n" }.join}\r\n")
      io.read
    ensure
      io.close if sni
    end
  end

  def expect_response(name, status, reason = '', path: '/', sni: nil)
    wire = exchange(name, path, sni)
    if status == 444
      assert_empty wire, "#{name}#{path} should close silently"
    else
      assert_match(/\AHTTP\/1\.1 #{status} /, wire, "#{name}#{path}")
      refute_match(/^X-Gate-/i, wire)
      assert_unbranded(wire)
      refute_includes wire, reason unless reason.empty?
    end
    protocol = sni ? 'https1.1' : 'http1.1'
    protocol = "#{protocol}-http1.1" if path == '/backend'
    @events << [@scopes.fetch(name, 'default'), protocol, status, reason]
    wire
  end

  def assert_unbranded(wire)
    headers, body = wire.split("\r\n\r\n", 2)
    refute_match(/^(?:Server|X-(?:Angie|Nginx)(?:-[^:]+)?):/i, headers)
    refute_match(/\b(?:angie|nginx)\b/i, body.to_s)
  end

  def test_public_challenge_and_metrics_errors_do_not_identify_gateway
    host('secure', 'force_ssl'=>true)
    Store.save('settings', Store.settings.merge('blocked_response'=>'403', 'default_site'=>'block'))
    challenge = '/.well-known/acme-challenge/test-token'
    with_angie do
      %w[unknown deny upgrade app].each do |name|
        [[challenge + '?extra=1', 'GET'], [challenge + '/extra', 'GET'], [challenge, 'POST']].each do |path, method|
          wire = exchange(name, path, nil, method: method)
          assert_match(/\AHTTP\/1\.1 404 /, wire)
          assert_unbranded(wire)
          assert_equal 'Request failed', wire.split("\r\n\r\n", 2).last
        end
      end
      wire = exchange('secure', challenge, 'secure')
      assert_match(/\AHTTP\/1\.1 404 /, wire)
      assert_unbranded(wire)
      [['/metrics?extra=1', 'GET'], ['/metrics', 'POST']].each do |path, method|
        wire = exchange('metrics', path, nil, method: method)
        assert_match(/\AHTTP\/1\.1 403 /, wire)
        assert_unbranded(wire)
        assert_equal 'Request failed', wire.split("\r\n\r\n", 2).last
      end
      denied = exchange('metrics', '/metrics', nil)
      assert_unbranded(denied)
      assert_equal '{"error":"Access denied"}', denied.split("\r\n\r\n", 2).last
      assert_empty @requests
      # Real proofs and passthrough payloads are not rewritten.
      HttpChallenge.with_token('app.test', 'test-token', 'Local proof') do
        assert_equal 'Local proof', exchange('app', challenge, nil).split("\r\n\r\n", 2).last
      end
      wire = exchange('app', challenge, nil)
      assert_unbranded(wire)
      assert_equal 'Upstream', wire.split("\r\n\r\n", 2).last
      assert_equal "GET #{challenge} HTTP/1.1\r\n", @requests.pop
      wire = exchange('app', '/backend', nil)
      assert_unbranded(wire)
      assert_equal 'Upstream', wire.split("\r\n\r\n", 2).last
      assert_equal "GET /backend HTTP/1.1\r\n", @requests.pop

      # TLS, HTTP/2 and HTTP/3 use the same filter and neutral error paths.
      next unless system('curl', '-V', out: File::NULL, err: File::NULL)
      features = Open3.capture3('curl', '-V').first
      {'HTTP2'=>'--http2', 'HTTP3'=>'--http3-only'}.each do |feature, flag|
        next unless features.split.include?(feature)
        next if feature == 'HTTP3' && !Proxy.http3_supported?
        port = Proxy.https_port
        response, error, result = Open3.capture3('curl', '-ksS', flag, '--noproxy', '*', '--max-time', '3',
                                                '--resolve', "secure.test:#{port}:127.0.0.1",
                                                '-D', '-', '-w', 'version=%{http_version}',
                                                "https://secure.test:#{port}#{challenge}")
        assert result.success?, error
        assert_includes response, "version=#{feature[-1]}"
        assert_match(/\AHTTP\/#{feature[-1]} 404/, response)
        assert_unbranded(response)
      end
    end
  end

  def test_host_availability_after_access_and_without_replaying_writes
    unavailable = TCPServer.open(LOOPBACK, 0) { |socket| socket.addr[1] }
    # Reserve both test ports until the kernel has allocated different ones.
    second = TCPServer.open(LOOPBACK, 0) { |socket| socket.addr[1] }
    while second == unavailable
      second = TCPServer.open(LOOPBACK, 0) { |socket| socket.addr[1] }
    end
    html = '<h1>Out of service</h1><p>$uri</p>'
    host('offline-html', 'port'=>unavailable, 'offline_action'=>'html', 'offline_html'=>html)
    host('offline-neutral', 'port'=>unavailable)
    host('healthy', 'offline_action'=>'html', 'offline_html'=>html)
    host('offline-target', 'port'=>unavailable, 'offline_action'=>'target', 'offline_scheme'=>'http',
         'offline_target'=>LOOPBACK, 'offline_port'=>@target.addr[1], 'offline_html'=>html)
    host('offline-both', 'port'=>unavailable, 'offline_action'=>'target', 'offline_scheme'=>'http',
         'offline_target'=>LOOPBACK, 'offline_port'=>second, 'offline_html'=>html)
    host('maintenance-neutral', 'maintenance_enabled'=>true)
    host('maintenance-html', 'maintenance_enabled'=>true, 'maintenance_action'=>'html', 'maintenance_html'=>html,
         'locations'=>[{'path'=>'/private', 'target'=>LOOPBACK,'port'=>@target.addr[1],
                        'access'=>{'login'=>'none','deny_ids'=>[@list]}}])
    host('maintenance-target', 'port'=>unavailable, 'maintenance_enabled'=>true, 'maintenance_action'=>'target',
         'maintenance_scheme'=>'http', 'maintenance_target'=>LOOPBACK, 'maintenance_port'=>@target.addr[1])
    password = SecureRandom.hex(16)
    list = Store.save('user_lists', 'name'=>'Visitors', 'type'=>'local', 'enabled'=>true)
    member = Store.save('members', 'list_id'=>list['id'], 'enabled'=>true, 'username'=>'sample', 'password_hash'=>Identity.password_hash(password))
    host('maintenance-login', 'maintenance_enabled'=>true, 'login'=>'basic', 'user_list_ids'=>[list['id']])
    host('maintenance-gui', 'maintenance_enabled'=>true, 'login'=>'gui', 'user_list_ids'=>[list['id']])
    host('maintenance-denied', 'maintenance_enabled'=>true, 'deny_ids'=>[@list])
    with_angie do
      body = ->(wire) { wire.split("\r\n\r\n", 2).last }
      wire = exchange('offline-neutral', '/', nil)
      assert_match(/\AHTTP\/1\.1 502 /, wire)
      wire = exchange('offline-html', '/', nil)
      assert_match(/\AHTTP\/1\.1 503 /, wire)
      assert_equal html, body.call(wire)
      assert_match(/^Content-Security-Policy: sandbox/i, wire)
      wire = exchange('healthy', '/backend-502', nil)
      assert_match(/\AHTTP\/1\.1 502 /, wire)
      assert_equal 'Upstream', body.call(wire)
      assert_equal "GET /backend-502 HTTP/1.1\r\n", @requests.pop
      @request_headers.pop
      wire = exchange('offline-target', '/availability', nil,
                      headers:{'Authorization'=>'Bearer private', 'Cookie'=>'secret=private'})
      assert_match(/\AHTTP\/1\.1 200 /, wire)
      assert_equal 'Upstream', body.call(wire)
      assert_equal "GET /availability HTTP/1.1\r\n", @requests.pop
      refute_match(/Authorization|Cookie|private/i, @request_headers.pop)
      assert_equal html, body.call(exchange('offline-target', '/availability', nil, method:'POST'))
      assert_empty @requests
      assert_equal html, body.call(exchange('offline-both', '/', nil))
      wire = exchange('maintenance-neutral', '/', nil)
      assert_match(/\AHTTP\/1\.1 503 /, wire)
      assert_includes body.call(wire), 'maintenance'
      wire = exchange('maintenance-html', '/', nil)
      assert_match(/\AHTTP\/1\.1 503 /, wire)
      assert_equal html, body.call(wire)
      assert_empty exchange('maintenance-html', '/private', nil)
      assert_empty exchange('maintenance-denied', '/', nil)
      assert_match(/\AHTTP\/1\.1 303 /, exchange('maintenance-gui', '/', 'maintenance-gui'))
      gui_scope = @scopes.fetch('maintenance-gui')
      gui = Store.get('hosts', gui_scope.split(':').last.to_i)
      token = Identity.issue(gui_scope, gui, member, remember:true)
      wire = exchange('maintenance-gui', '/', 'maintenance-gui',
                      headers:{'Cookie'=>"__Host-s_#{Identity.digest(gui_scope)[0,12]}=#{token}"})
      assert_match(/\AHTTP\/1\.1 503 /, wire)
      assert_includes body.call(wire), 'maintenance'
      wire = exchange('maintenance-login', '/', 'maintenance-login')
      assert_match(/\AHTTP\/1\.1 401 /, wire)
      refute_includes body.call(wire), 'maintenance'
      wire = exchange('maintenance-login', '/', 'maintenance-login',
                      headers:{'Authorization'=>"Basic #{Base64.strict_encode64("sample:#{password}")}"})
      assert_match(/\AHTTP\/1\.1 503 /, wire)
      assert_includes body.call(wire), 'maintenance'
      assert_empty @requests
      wire = exchange('maintenance-target', '/availability', nil)
      assert_match(/\AHTTP\/1\.1 200 /, wire)
      assert_equal "GET /availability HTTP/1.1\r\n", @requests.pop
      assert_empty @requests
      assert_match(/\AHTTP\/1\.1 404 /, exchange('maintenance-html', '/_nrg/availability-maintenance', nil))
      record = Store.get('hosts', @scopes.fetch('maintenance-neutral').split(':').last.to_i)
      Store.save('hosts', record.merge('maintenance_enabled'=>false))
      Proxy.apply
      assert_equal 'Upstream', body.call(exchange('maintenance-neutral', '/', nil))
      assert_equal "GET / HTTP/1.1\r\n", @requests.pop
    end
  end

  def test_global_and_host_custom_gateway_errors
    global_html = '<h1>Global error</h1><p>$uri</p>'
    host_html = '<h1>Host error</h1>'
    settings = Store.settings.merge('error_page_mode'=>'html', 'error_html'=>global_html,
                                    'default_site'=>'404', 'blocked_response'=>'403')
    Store.save('settings', settings)
    unavailable = TCPServer.open(LOOPBACK, 0) { |socket| socket.addr[1] }
    host('inherit-errors', 'port'=>unavailable)
    host('own-errors', 'port'=>unavailable, 'error_page_mode'=>'html', 'error_html'=>host_html)
    host('neutral-errors', 'port'=>unavailable, 'error_page_mode'=>'neutral')
    host('explicit-offline', 'port'=>unavailable, 'offline_action'=>'html', 'offline_html'=>'<h1>Offline</h1>')
    host('custom-maintenance', 'maintenance_enabled'=>true, 'login'=>'gui')
    with_angie do
      body = ->(wire) { wire.split("\r\n\r\n", 2).last }
      wire = exchange('unknown', '/', nil)
      assert_match(/\AHTTP\/1\.1 404 /, wire)
      assert_equal global_html, body.call(wire)
      wire = exchange('inherit-errors', '/', nil)
      assert_match(/\AHTTP\/1\.1 502 /, wire)
      assert_equal global_html, body.call(wire)
      assert_match(/^Content-Security-Policy: sandbox/i, wire)
      assert_match(/^Cache-Control: no-store/i, wire)
      assert_equal host_html, body.call(exchange('own-errors', '/', nil))
      refute_includes body.call(exchange('neutral-errors', '/', nil)), global_html
      assert_equal '<h1>Offline</h1>', body.call(exchange('explicit-offline', '/', nil))
      assert_equal 'Upstream', body.call(exchange('app', '/backend-502', nil))
      wire = exchange('deny', '/', nil)
      assert_match(/\AHTTP\/1\.1 403 /, wire)
      assert_equal global_html, body.call(wire)
      assert_match(/\AHTTP\/1\.1 303 /, exchange('custom-maintenance', '/', 'custom-maintenance'))
      wire = exchange('own-errors', '/_nrg/custom-error', nil)
      assert_match(/\AHTTP\/1\.1 404 /, wire)
      refute_includes exchange('metrics', '/not-metrics', nil), global_html
      Store.save('settings', settings.merge('blocked_response'=>'444'))
      Proxy.apply
      assert_empty exchange('deny', '/', nil)
    end
  end

  def test_custom_error_page_validation
    assert_raises(Proxy::ConfigError) { Proxy.validate_error_page!({'error_page_mode'=>'inherit'}, global:true) }
    assert_raises(Proxy::ConfigError) { Proxy.validate_error_page!({'error_page_mode'=>'html'}) }
    assert_raises(Proxy::ConfigError) { Proxy.validate_error_page!({'error_html'=>'x' * 262_145}) }
    assert_nil Proxy.error_html({}, global:{})
  end

  def test_rejected_handshake_logs_only_the_matching_sni
    Logbook.refresh_servers(startup:true)
    reader, writer = IO.pipe
    with_angie(binary:'angie-debug', err:writer) do
      ['Unknown.Example.test', nil, '192.0.2.1'].each do |name|
        Socket.tcp(LOOPBACK, Proxy.https_port) do |socket|
          tls = OpenSSL::SSL::SSLSocket.new(socket)
          tls.hostname = name if name
          assert_raises(OpenSSL::SSL::SSLError) { tls.connect }
        end
      end
    end
    writer.close
    Logbook.consume(reader)
    AccessArchive.flush
    assert_equal %w[unknown.example.test / /], File.readlines(LogFiles.active('tls_rejected')).map { |line| line.chomp.split('sni=').last }
  ensure
    reader&.close
    writer&.close
  end

  def with_angie(binary:'angie', err:STDERR)
    Proxy.apply(bootstrap:true)
    pid = spawn(binary, '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;', err:err)
    Timeout.timeout(10) do
      version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(version)
      yield
    end
  ensure
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def exercise(status)
    with_angie do
      expect_response('unknown', status, 'unassigned_host')
      expect_response('unknown', status, 'unassigned_host', sni:'gui')
      expect_response('deny', status, 'deny_list')
      expect_response('app', status, 'deny_list', path:'/private/file')
      expect_response('restricted', status, 'default_deny')
      expect_response('upgrade', status, 'default_deny')
      expect_response('upgrade', 301, path:'/public/file')
      expect_response('locked', status, 'hard_lock')
      expect_response('edge', status, 'cloudflare_required')
      expect_response('blocked', status, 'deny_list')
      expect_response('stream', status, 'deny_list')
      expect_response('stream', status, 'deny_list', sni:'stream')
      expect_response('gui', 308)
      expect_response('blocked', status, 'deny_list', sni:'blocked')
      expect_response('blocked', status, 'deny_list', sni:'blocked', path:'/_gate/login')
      expect_response('stream', status, 'deny_list', sni:'stream', path:'/_gate/login')
      assert_match(/^WWW-Authenticate: Basic /i, expect_response('basic', 401, sni:'basic'))
      assert_includes expect_response('gui', 303, sni:'gui'), '/_gate/login'
      assert_includes expect_response('app', 403, path:'/backend'), 'Upstream'
      # Missing scrape credentials are a regular 403, excluded from access events.
      assert_match(/\AHTTP\/1\.1 403 /, exchange('metrics', '/metrics', nil))
      Store.save('settings', Store.settings.merge('global_ids'=>[@list]))
      expect_response('gui', status, 'global_block')
      expect_response('deny', status, 'global_block', path:'/.well-known/acme-challenge/test')
      expect_response('unknown', status, 'global_block')
      expect_response('admin', status, 'global_block', path:'/login', sni:'admin')
      expect_response('metrics', status, 'global_block', path:'/metrics')
      assert_equal 1, @requests.size
      assert_equal "GET /backend HTTP/1.1\r\n", @requests.pop
    end
    actual = File.foreach(Logbook.active).map do |line|
      assert_match LiveTraffic::ANGIE_LINE, line
      event = JSON.parse(line)
      if event['block'] == 'unassigned_host'
        assert_equal 'angie', event['source']
      elsif !event['block'].to_s.empty?
        assert_equal 'access-denied', event['source']
      elsif event['status'] == 403
        assert_equal 'upstream', event['source']
      end
      [*event.values_at('scope', 'scheme', 'status'), event['block'].to_s]
    end
    assert_equal @events.tally, actual.tally
  end

  def test_invalid_default_requests_close_and_have_a_distinct_reason
    with_angie do
      [
        "GET\r\n\r\n",
        "GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: invalid?host.test\r\nConnection: close\r\n\r\n"
      ].each do |request|
        Socket.tcp(LOOPBACK, Proxy.http_port) do |socket|
          socket.write(request)
          assert_empty socket.read
        end
      end
      expect_response('unknown', 444, 'unassigned_host')
      %w[Other.Example.:8080 192.0.2.1:80 [2001:db8::1]:80].each do |host|
        Socket.tcp(LOOPBACK, Proxy.http_port) do |socket|
          socket.write("GET /private?token=hidden HTTP/1.1\r\nHost: #{host}\r\nConnection: close\r\n\r\n")
          assert_empty socket.read
        end
      end
      # After selecting a configured host, malformed headers stay a local 400.
      Socket.tcp(LOOPBACK, Proxy.http_port) do |socket|
        socket.write("GET / HTTP/1.1\r\nHost: app.test\r\nHost: duplicate.test\r\nConnection: close\r\n\r\n")
        assert_match(/\AHTTP\/1\.1 400 /, socket.read)
      end
      assert_match(/\AHTTP\/1\.1 400 /, exchange('app', '/bad-request', nil))
      assert_equal "GET /bad-request HTTP/1.1\r\n", @requests.pop
      assert_empty @requests
    end
    rows = File.readlines(Logbook.active).map { |line| JSON.parse(line) }
    assert_equal 3, rows.count { |row| row.values_at('scope','status','bytes','source','block') == ['default',444,0,'angie','invalid_request'] }
    assert_equal %w[unknown.test other.example / /], rows.select { |row| row['block'] == 'unassigned_host' }.map { |row| row['url'] }
    assert_equal 4, rows.count { |row| row.values_at('scope','status','source','block') == ['default',444,'angie','unassigned_host'] }
    assert_equal 2, rows.count { |row| row['status'] == 400 && row['block'].to_s.empty? }
    assert_equal 1, rows.count { |row| row.values_at('status','source') == [400,'upstream'] }
  end

  def test_native_ip_rules_and_immediate_invalidation
    host('both', 'allow_ids'=>[@list], 'deny_ids'=>[@list], 'conflict'=>'allow', 'default_rule'=>'deny')
    host('either', 'login'=>'gui', 'logic'=>'or', 'allow_ids'=>[@list], 'default_rule'=>'deny')
    host('challenge', 'login'=>'gui', 'logic'=>'or', 'deny_ids'=>[@list])
    with_angie do
      # Prove the internal Angie request really avoids Ruby for these paths.
      calls = Queue.new
      original = PortalPolicy.method(:new)
      PortalPolicy.stub(:new, -> { calls << true; original.call }) do
        assert_includes exchange('both', '/', nil), 'Upstream'
        assert_empty exchange('deny', '/', nil)
        assert_empty exchange('restricted', '/', nil)
        assert_empty exchange('app', '/private/file', nil)
        assert_includes exchange('either', '/', 'either'), 'Upstream'
        assert calls.empty?
        assert_match(/303/, exchange('challenge', '/', 'challenge'))
        refute calls.empty?
        calls.clear
        Store.save('lists', Store.get('lists', @list).merge('entries'=>['192.0.2.1']))
        assert_empty exchange('both', '/', nil)
        refute calls.empty?
        assert_includes exchange('deny', '/', nil), 'Upstream'
      end
    end
  end

  def test_native_marker_requires_commit_and_rollback_cannot_reenable_it
    marker = File.join(@tmp, 'test-marker')
    Store.db.transaction(rollback: :always) do
      Store.publish_acl(marker)
      refute File.exist?(marker)
    end
    refute File.exist?(marker)
    Store.db.transaction do
      Store.publish_acl(marker)
      refute File.exist?(marker)
    end
    assert File.exist?(marker)
    Store.db.transaction(rollback: :always) do
      Store.save('lists', Store.get('lists', @list).merge('entries'=>['192.0.2.1']))
      refute File.exist?(marker)
    end
    refute File.exist?(marker)
  end

  def test_dynamic_sources_and_custom_directives_use_ruby
    row = Store.get('hosts', @scopes['app'].split(':').last)
    dns = Store.save('lists', 'name'=>'Dynamic', 'type'=>'dns', 'entries'=>['dynamic.example.org'])
    rules = NativeAccess.new(Store.settings, '/test-marker')
    assert_nil rules.check(row, row.merge('allow_ids'=>[dns['id']]), 0)
    assert_nil rules.check(row.merge('advanced'=>'set $custom 1;'), row, 0)
    assert_nil rules.check(row.merge('cloudflare_only'=>true), row, 0)
    trusted = NativeAccess.new(Store.settings.merge('trusted_proxies'=>['127.0.0.1']), '/test-marker')
    assert_nil trusted.check(row, row, 0)
  end

  def test_native_hard_lock_revokes_access_without_reload
    with_angie do
      assert_includes exchange('app', '/', nil), 'Upstream'
      Store.save('locks', 'scope'=>@scopes.fetch('app'), 'type'=>'hard', 'rule'=>LOOPBACK)
      assert_empty exchange('app', '/', nil)
    end
  end

  def test_keep_alive_requests_close_even_when_monitoring_is_off
    Store.save('settings', Store.settings.merge('monitoring_enabled'=>false))
    with_angie do
      assert_empty exchange('unknown', '/', nil, connection:'keep-alive')
      assert_empty exchange('deny', '/', nil, connection:'keep-alive')
      assert_empty exchange('blocked', '/_gate/login', 'blocked', connection:'keep-alive')
    end
    refute File.exist?(Logbook.active)
  end

  def test_https_transport_selection_by_name
    host('tcp', 'force_ssl'=>true, 'http3'=>false, 'http2'=>true)
    host('quic', 'force_ssl'=>true)
    Proxy.stub(:http3_supported?, false) do
      config = Proxy.preview
      refute_match(/listen .* quic|http3 on|add_header Alt-Svc/, config)
      assert_includes config, "listen #{Proxy.https_port} ssl;"
    end
    skip 'Angie with HTTP/3 required' unless Proxy.http3_supported?
    config = Proxy.preview
    assert_equal 1, config.scan(/listen \d+ quic reuseport/).size
    assert_includes config, 'http3 off;'
    assert_includes config, 'http2 on;'
    with_angie do
      assert_match(/^Alt-Svc: h3=":443"; ma=3600/i, exchange('quic', '/', 'quic'))
      refute_match(/^Alt-Svc:/i, exchange('tcp', '/', 'tcp'))
      refute_match(/^Alt-Svc:/i, exchange('quic', '/', nil))
      refute_match(/^Alt-Svc:/i, exchange('admin', '/', 'admin'))
      next unless system('curl', '-V', out: File::NULL) && `curl -V`.include?('HTTP3')
      port = Proxy.https_port
      fetch = lambda do |name, *extra|
        Open3.capture3('curl', '-ksS', '--http3-only', '--noproxy', '*', '--max-time', '2',
                       '--resolve', "#{name}.test:#{port}:127.0.0.1", '-D', '-', '-w', 'version=%{http_version}',
                       *extra, "https://#{name}.test:#{port}/")
      end
      response, error, result = fetch.call('quic')
      assert result.success?, error
      assert_match(/HTTP\/3 403/, response)
      assert_includes response, 'Upstream'
      assert_includes response, 'version=3'
      assert_includes response.downcase, %(alt-svc: h3=":#{port}"; ma=3600)
      refute_includes fetch.call('tcp').first, 'Upstream'
      refute_includes fetch.call('quic', '-H', 'Host: tcp.test').first, 'Upstream'
      assert_equal 3, @requests.size
      h2, error, result = Open3.capture3('curl', '-ksS', '--http2', '--noproxy', '*', '--max-time', '2',
                                         '--resolve', "tcp.test:#{port}:127.0.0.1", '-w', 'version=%{http_version}',
                                         "https://tcp.test:#{port}/")
      assert result.success?, error
      assert_includes h2, 'version=2'
      logs = File.readlines(Logbook.active).map { |line| JSON.parse(line) }
      assert_equal %w[http1.1 http2 http3 https1.1], logs.map { |row| row['scheme'].split('-').first }.uniq.sort
      targets = logs.filter_map do |row|
        next unless row['url']
        uri = URI.parse(row['url'])
        [row['scheme'], uri.scheme, uri.host]
      end
      assert_includes targets, %w[http3-http1.1 https quic.test]
      assert_includes targets, %w[http2-http1.1 https tcp.test]
    end
  end

  def test_access_log_distinguishes_client_protocols_with_one_http11_backend
    # Use Angie itself as the HTTP/2 and QUIC client, including on CI images
    # where curl lacks HTTP/3. All five requests reach the same host.
    cert = Certificates.issue('type'=>'internal', 'domains'=>['wire.test'])
    host('wire', 'certificate_id'=>cert['id'], 'http2'=>true, 'http3'=>true)
    port = TCPServer.open(LOOPBACK, 0) { |s| s.addr[1] }
    client = <<~CONF
      server {
        listen #{LOOPBACK}:#{port};
        set $gate_log_scope admin;
        proxy_ssl_server_name on;
        proxy_ssl_name wire.test;
        proxy_set_header Host wire.test;
        location /two { proxy_pass https://#{LOOPBACK}:#{Proxy.https_port}; proxy_http_version 2; }
        location /three { proxy_pass https://#{LOOPBACK}:#{Proxy.https_port}; proxy_http_version 3; }
      }
    CONF
    Store.save('settings', Store.settings.merge('advanced_http'=>client))
    with_angie do
      assert_includes exchange('wire', '/', nil, version:'1.0'), 'Upstream'
      assert_includes exchange('wire', '/', nil), 'Upstream'
      assert_includes exchange('wire', '/', 'wire'), 'Upstream'
      Net::HTTP.start(LOOPBACK, port, nil) do |http|
        %w[/two /three].each { |path| assert_equal 'Upstream', http.get(path).body }
      end
    end
    rows = File.readlines(Logbook.active).map { |line| JSON.parse(line) }
    wire = rows.select { |row| row['scope'] == @scopes['wire'] }
    assert_equal %w[http-http1.1 http1.1-http1.1 http2-http1.1 http3-http1.1 https1.1-http1.1], wire.map { |row| row['scheme'] }.sort
    assert_equal 5, @requests.size
    5.times { assert_match %r{ HTTP/1\.1\r\n\z}, @requests.pop }
  end

  def test_default_closes_without_http_response
    exercise(444)
  end

  def test_forbidden_mode_preserves_denial_reasons
    Store.save('settings', Store.settings.merge('blocked_response'=>'403', 'default_site'=>'block'))
    exercise(403)
  end
end
