# frozen_string_literal: true

require_relative 'helper'
require_relative 'login_form_client'
require_relative '../lib/app'
require_relative '../lib/access_listener'
require_relative '../lib/proxy'
require_relative '../lib/stream_relay'
require_relative '../lib/relay_process'
require 'net/http'
require 'puma'
require 'timeout'

class ProxyTest < GateTest
  include LoginFormClient

  PORTS = %w[NRG_PUMA_PORT NRG_PUBLIC_PORT NRG_CHECK_PORT NRG_STATUS_PORT NRG_HTTP_PORT NRG_HTTPS_PORT NRG_ADMIN_PORT NRG_METRICS_PORT].freeze

  def setup
    @old_env = ENV.to_h.slice(*PORTS, 'NRG_IPV6')
    super
    Gate.setup
    sockets = PORTS.map { TCPServer.new('127.0.0.1', 0) }
    PORTS.zip(sockets).each { |key, socket| ENV[key] = socket.local_address.ip_port.to_s }
    sockets.each(&:close)
    if ENV['YSNP_CONTAINER']
      ENV.delete('NRG_PUBLIC_PORT')
      ENV.delete('NRG_CHECK_PORT')
    end
    ENV['NRG_IPV6'] = '0'
  end

  # Setup releases the service ports so Angie can bind them later. Keep any
  # collisions open while choosing another port so the OS cannot reuse them.
  def fixture_listener
    reserved = ENV.values_at(*PORTS)
    collisions = []
    loop do
      socket = TCPServer.new('127.0.0.1', 0)
      return socket unless reserved.include?(socket.local_address.ip_port.to_s)
      collisions << socket
    end
  ensure
    collisions.each(&:close)
  end

  def fixture_port
    socket = fixture_listener
    socket.local_address.ip_port
  ensure
    socket&.close
  end

  def test_fixture_listener_leaves_service_ports_available
    conflict = TCPServer.new('127.0.0.1', 0)
    ENV['NRG_HTTP_PORT'] = conflict.local_address.ip_port.to_s
    available = fixture_listener
    sockets = [conflict, available]
    TCPServer.stub(:new, ->(*_) { sockets.shift }) do
      assert_same available, fixture_listener
    end
    assert conflict.closed?
    refute available.closed?
    TCPServer.open('127.0.0.1', Proxy.http_port) { |server| assert_equal Proxy.http_port, server.local_address.ip_port }
  ensure
    conflict&.close
    available&.close
  end

  def test_public_host_links_use_public_sources_and_listener_ports
    item = {'type'=>'proxy', 'domains'=>['*.test', 'public.test/sub/app'], 'scheme'=>'https', 'target'=>'internal'}
    assert_equal "http://public.test:#{ENV['NRG_HTTP_PORT']}/sub/app", Proxy.public_host_url(item)
    secure = "https://public.test:#{ENV['NRG_HTTPS_PORT']}/sub/app"
    assert_equal secure, Proxy.public_host_url(item.merge('certificate_id'=>5))
    assert_equal secure, Proxy.public_host_url(item.merge('force_ssl'=>true))
    assert_equal secure, Proxy.public_host_url(item.merge('locations'=>[{'access'=>{'login'=>'basic'}}]))
    assert_nil Proxy.public_host_url(item.merge('domains'=>['*.example.test/path']))
    assert_nil Proxy.public_host_url(item.merge('domains'=>['bad@name.test/path']))
    assert_nil Proxy.public_host_url(item.merge('domains'=>['public.test///other.test']))
    ENV['NRG_HTTP_PORT'] = '80'
    assert_equal 'http://[2001:db8::1]/app', Proxy.public_host_url(item.merge('domains'=>['2001:db8::1/app']))
  end

  def teardown
    @puma&.stop(true)
    @public&.stop
    @checks&.stop
    (PORTS + ['NRG_IPV6']).each { |key| ENV[key] = @old_env[key] }
    super
  end

  def private_response(response)
    %w[Server X-Powered-By X-AspNet-Version Via].each { |header| assert_nil response[header] }
    refute_match(/nginx|angie|puma|ruby|tabler/i, response.body.to_s)
    response
  end

  def start_challenges
    @puma = Puma::Server.new(App.new, nil, min_threads: 0, max_threads: 3)
    @puma.add_tcp_listener('127.0.0.1', 0)
    ENV['NRG_PUMA_PORT'] = @puma.connected_ports.first.to_s
    @puma.run
  end

  def start_public
    @checks = AccessListener.new
    @public = PortalProcess.new(public_socket: File.join(Store.data, 'run', 'public.sock'))
  end

  def proxy_record
    { 'domains' => ['app.example.test'], 'type' => 'proxy', 'target' => '127.0.0.1', 'port' => 9999,
      'enabled' => true, 'login' => 'basic', 'http2' => true, 'websockets' => true, 'block_exploits' => true }
  end

  def test_access_url_modes_filter_the_original_uri_before_the_ram_log
    start_challenges
    @checks = AccessListener.new
    Store.save('settings', Store.settings.merge('access_log_redact_terms'=>['ticket.id']))
    %w[sanitized domain disabled allowlist].each do |mode|
      host = {'domains'=>["#{mode}.test"], 'type'=>'dead', 'enabled'=>true}
      host['access_log_url'] = mode unless mode == 'sanitized'
      host['domains'] << '*.sanitized.test' if mode == 'sanitized'
      host['access_log_paths'] = %w[/Public/v1.0+ /key/private] if mode == 'allowlist'
      Store.save('hosts', host)
    end
    stream_port = fixture_port
    Store.save('streams', 'incoming_port'=>stream_port, 'tcp'=>true, 'port'=>6543, 'target'=>'127.0.0.1',
                          'login'=>'gui', 'enabled'=>true, 'auth_domain'=>'portal.test', 'access_log_url'=>'domain')
    cases = [
      ['sanitized', '/photos/view?key=private', '/photos/view'],
      ['portal', '/private?private', ''],
      ['foo?private.sanitized', '/photos', nil],
      ['sanitized', '/API/Key/private/nested/code/other', '/API/Key/[redacted]'],
      ['sanitized', '/code/private', '/code/[redacted]'],
      ['sanitized', '/reset/private', '/reset/[redacted]'],
      ['sanitized', '/Ticket.ID/private', '/Ticket.ID/[redacted]'],
      ['sanitized', '/ticketXid/page', '/ticketXid/page'],
      ['sanitized', '/k%65y/private', '/[redacted]'],
      ['sanitized', '/api%252fkey/private', '/[redacted]'],
      ['sanitized', '/.well-known/acme-challenge/private', '/.well-known/acme-challenge/[redacted]'],
      ['domain', '/private?private', ''],
      ['disabled', '/private', nil],
      ['allowlist', '/Public/v1.0+?private', '/Public/v1.0+'],
      ['allowlist', '/Public/v1.0+/private', ''],
      ['allowlist', '/Public/v1X0+', ''],
      ['allowlist', '/public/v1.0+', ''],
      ['allowlist', '/key/private', '']
    ]
    Proxy.apply(bootstrap:true)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;')
    Timeout.timeout(10) do
      version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(version)
      Net::HTTP.start('127.0.0.1', Proxy.http_port, nil) do |http|
        cases.each do |mode, path, _|
          # Angie rejects a malformed Host before selecting the wildcard server.
          if mode == 'foo?private.sanitized'
            http.max_retries = 0
            assert_raises(EOFError) { http.get(path, 'Host'=>"#{mode}.test") }
          else
            code = mode == 'portal' ? '308' : '404'
            assert_equal code, http.get(path, 'Host'=>"#{mode}.test").code
          end
        end
      end
      sleep(0.01) until File.foreach(Logbook.active).count >= cases.size
      raw = File.read(Logbook.active)
      refute_includes raw, 'private'
      events = raw.lines.map { |line| JSON.parse(line) }
      expected = cases.map { |mode, _, path| path ? "http://#{mode}.test#{path}" : '' }
      assert_equal ['http1.1'], events.map { |event| event['scheme'] }.uniq
      assert raw.lines.all? { |line| LiveTraffic::ANGIE_LINE.match?(line) }
      wire_urls = expected.dup
      wire_urls[cases.index { |mode,| mode == 'foo?private.sanitized' }] = '/'
      assert_equal wire_urls, events.map { |event| event['url'] }
      events.each { |event| RamEvents.record(event, Time.now.to_i) }
      assert_equal expected.map { |url| url.empty? ? nil : url }, RamEvents.recent.reverse.map { |row| row['url'] }
    end
  ensure
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_cloudflare_visitor_forwarding_and_error_sources
    Store.save('settings', Store.settings.merge('blocked_response'=>'403'))
    @checks = AccessListener.new
    target = fixture_listener
    host = Store.save('hosts', proxy_record.merge('login'=>'none', 'force_ssl'=>true,
      'cloudflare_only'=>true, 'port'=>target.local_address.ip_port, 'persist_access_log'=>true))
    Proxy.apply(bootstrap:true)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;')
    requests = Queue.new
    backend = Thread.new do
      loop do
        peer = target.accept
        requests << peer.gets("\r\n\r\n")
        peer.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 14\r\nConnection: close\r\n\r\nRequest failed")
      ensure
        peer&.close
      end
    end
    Timeout.timeout(10) do
      version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(version)
      client = Net::HTTP.new('app.example.test', Proxy.https_port, nil)
      client.ipaddr = '127.0.0.1'
      client.use_ssl = true
      client.verify_mode = OpenSSL::SSL::VERIFY_NONE
      headers = {'X-Real-IP'=>'192.0.2.10', 'X-Forwarded-For'=>'192.0.2.11', 'X-Gate-Visitor'=>'192.0.2.12'}
      client.start do |http|
        Feeds.update('cloudflare', ['192.0.2.0/24'], 3600)
        assert_equal '403', http.get('/', headers.merge('CF-Connecting-IP'=>'198.51.100.1')).code
        assert requests.empty?
        Feeds.update('cloudflare', ['127.0.0.1/32'], 3600)
        ['198.51.100.2', '2001:db8::1', nil].each do |ip|
          fields = ip ? headers.merge('CF-Connecting-IP'=>ip) : headers
          assert_equal '403', http.get('/', fields).code
          request = requests.pop
          refute_match(/^X-Gate-Visitor:/i, request)
          %w[X-Real-IP X-Forwarded-For].each do |name|
            assert_equal [ip || '127.0.0.1'], request.scan(/^#{name}: ([^\r]+)\r$/i).flatten
          end
        end
        assert_equal '403', http.get('/.env', headers).code
        assert requests.empty?
        backend.kill.join
        target.close
        assert_equal '502', http.get('/', headers.merge('CF-Connecting-IP'=>'198.51.100.3')).code
      end
      # Angie can finish sending the 502 before its access-log phase runs.
      # Drain the workers before checking all six entries.
      Process.kill('QUIT', pid)
      Process.wait(pid)
      pid = nil
      rows = File.foreach("#{Proxy.directory}/access.log").filter_map do |line|
        event = JSON.parse(line)
        assert_equal (event['source'] == 'upstream' ? 'https1.1-http1.1' : 'https1.1'), event['scheme'] if event['scope'] == "hosts:#{host['id']}"
        event.values_at('ip', 'source') if event['scope'] == "hosts:#{host['id']}"
      end
      assert_equal [['127.0.0.1','access-denied'], ['198.51.100.2','upstream'],
                    ['2001:db8::1','upstream'], ['127.0.0.1','upstream'], ['127.0.0.1','angie'],
                    ['198.51.100.3','angie']], rows
    end
  ensure
    backend&.kill&.join
    target&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_upstream_identity_exception_is_explicit_and_primary_only
    route = {'path'=>'/special', 'target'=>'alternate.test', 'port'=>443, 'scheme'=>'https'}
    host = proxy_record.merge('id'=>1,'scheme'=>'https','websockets'=>false,'locations'=>[route],
      'upstream_host'=>'camera.test', 'upstream_tls_name'=>'internal.test', 'upstream_verify'=>false)
    %w[1.1 2 3].each do |version|
      host['upstream_http_version'] = version
      config = Proxy.locations(host.merge('upstream_insecure'=>true))
      assert_equal 1, config.scan('proxy_ssl_verify off;').length
      assert_equal 1, config.scan('proxy_ssl_verify on;').length
      assert_equal 1, config.scan('proxy_set_header Host camera.test;').length
      assert_equal 1, config.scan('proxy_set_header Host $forward_host;').length
      assert_equal 1, config.scan('proxy_ssl_name internal.test;').length
      assert_equal 2, Proxy.locations(host).scan('proxy_ssl_verify on;').length unless version == '1.1'
    end
    assert_raises(Proxy::ConfigError) { Proxy.locations(host.merge('upstream_host'=>"example.org\r\nX: y")) }
    assert_raises(Proxy::ConfigError) { Proxy.locations(host.merge('upstream_host'=>'$host')) }
  end

  def test_upstream_version_is_per_host_and_keeps_authorization_on_all_routes
    legacy = proxy_record.merge('id'=>1)
    original = Proxy.locations(legacy)
    assert_includes original, 'proxy_http_version 1.1;'
    assert_includes original, 'proxy_set_header Upgrade $http_upgrade;'
    refute_includes original, 'proxy_ssl_verify on;'
    assert_equal '1.1', Proxy.new_host['upstream_http_version']

    route = {'path'=>'/special', 'target'=>'alternate.test', 'port'=>443, 'scheme'=>'https'}
    host = legacy.merge('scheme'=>'https', 'websockets'=>false, 'locations'=>[route])
    %w[2 3].each do |version|
      item = host.merge('upstream_http_version'=>version, 'http3'=>false)
      config = Proxy.locations(item)
      assert_equal 2, config.scan("proxy_http_version #{version};").size
      assert_equal 2, config.scan('proxy_ssl_verify on;').size
      assert_equal 2, config.scan('proxy_ssl_session_reuse off;').size
      assert_equal 2, config.scan('proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;').size
      assert_equal 2, config.scan('proxy_set_header Connection "";').size
      assert_equal 2, config.scan('proxy_set_header Upgrade "";').size
      [0, 1].each do |index|
        assert_includes config, "auth_request /_nrg/check/#{index};"
        assert_includes config, "scgi_param GATE_LOCATION #{LocationPolicy.selector(item, index)};"
      end
      mixed = Proxy.locations(item.merge('websockets'=>true))
      assert_equal 2, mixed.scan('if ($gate_ws_upgrade) { proxy_http_version 1.1;').size
      assert_equal 2, mixed.scan('proxy_set_header Upgrade $gate_ws_upgrade;').size
      assert_equal 2, mixed.scan('proxy_ssl_verify on;').size
      assert_includes mixed, 'auth_request /_nrg/check/1;'
    end
    invalid = host.merge('upstream_http_version'=>'3', 'locations'=>[route.merge('scheme'=>'http')])
    assert_raises(Proxy::ConfigError) { Proxy.locations(invalid) }
    assert_raises(Proxy::ConfigError) { Proxy.upstream_version(invalid) }
    ['1.0', '2.0', 3, nil, '3; return 200'].each do |bad|
      assert_raises(Proxy::ConfigError) { Proxy.locations(host.merge('upstream_http_version'=>bad)) }
    end
    %w[2 3].each do |version|
      selected = host.merge('upstream_http_version'=>version)
      assert_raises(Proxy::ConfigError) { Proxy.locations(selected.merge('scheme'=>'http')) }
      assert_raises(Proxy::ConfigError) { Proxy.locations(selected.merge('login'=>'none')) }
      assert_raises(Proxy::ConfigError) { Proxy.locations(invalid.merge('upstream_http_version'=>version)) }
    end
    Store.save('hosts', host.except('id').merge('upstream_http_version'=>'3', 'http3'=>false))
    Proxy.stub(:http3_supported?, false) { assert_raises(Proxy::ConfigError) { Proxy.preview } }
    Proxy.stub(:http3_supported?, true) do
      config = Proxy.preview
      assert_includes config, 'proxy_http_version 3;'
      refute_includes config, ' quic reuseport'
    end
  end

  def test_host_client_protocols_default_on_for_https_even_with_a_plain_origin
    item = proxy_record.except('http2').merge('id'=>1, 'login'=>'none', 'scheme'=>'http')
    plain = Proxy.server(item, 'site.test', quic:true)
    refute_match(/http2 on|http3 on|add_header Alt-Svc|listen .* quic/, plain)
    secure = item.merge('force_ssl'=>true)
    %w[http2 http3].each do |key|
      assert Proxy.new_host[key]
      assert_includes Proxy.server(secure, 'site.test', quic:true), "#{key} on;"
      refute_includes Proxy.server(secure.merge('http3'=>false, key=>false), 'site.test', quic:true), "#{key} on;"
    end
    assert_includes Proxy.server(secure.merge('http2'=>false,'http3'=>true), 'site.test', quic:true), 'http2 on;'
    assert_includes Proxy.server(secure, 'site.test', quic:true), 'proxy_http_version 1.1;'
  end

  def test_live_angie_upstream_protocols_and_tls_identity
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    @checks = AccessListener.new
    cert = Certificates.issue('type'=>'internal', 'domains'=>['backend.test'])
    port = fixture_port
    # The disposable backend reports the actual transport it received.
    backend = <<~CONF
      server {
        listen 127.0.0.1:#{port} ssl;
        listen 127.0.0.1:#{port} quic reuseport;
        http2 on;
        http3 on;
        #{Proxy.tls(cert['id'])}
        location / { return 200 "$server_protocol $host"; }
      }
    CONF
    Store.save('settings', Store.settings.merge('advanced_http'=>backend, 'blocked_response'=>'403'))
    versions = {'legacy'=>'1.1', 'two'=>'2', 'three'=>'3', 'mismatch'=>'3', 'denied'=>'3'}
    versions.each do |name, version|
      tls_name = name == 'mismatch' ? 'wrong.test' : 'backend.test'
      host = proxy_record.merge('login'=>'none', 'domains'=>["#{name}.test"], 'scheme'=>'https',
                                'certificate_id'=>cert['id'], 'http3'=>false, 'websockets'=>true, 'port'=>port,
                                'advanced'=>"proxy_ssl_name #{tls_name};")
      host['default_rule'] = 'deny' if name == 'denied'
      host['upstream_http_version'] = version unless name == 'legacy'
      Store.save('hosts', host)
    end
    Proxy.apply(bootstrap:true)
    # Trust only the test CA in the fixture, without changing the system store.
    ca = "#{Proxy.directory}/test-ca.pem"
    File.write(ca, Certificates.ca_pem)
    config = File.read("#{Proxy.directory}/nginx.conf").gsub('/etc/ssl/certs/ca-certificates.crt', ca)
    file = "#{Proxy.directory}/upstreams.conf"
    File.write(file, config)
    Proxy.validate(file)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', file, '-g', 'daemon off;')
    Timeout.timeout(15) do
      revision = config[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(revision)
      Net::HTTP.start('127.0.0.1', Proxy.http_port, nil) do |client|
        {'legacy'=>'1.1', 'two'=>'2.0', 'three'=>'3.0'}.each do |name, protocol|
          result = client.get('/', 'Host'=>"#{name}.test")
          assert_equal '200', result.code
          assert_equal "HTTP/#{protocol} #{name}.test", result.body
        end
        probe = UpstreamProbe.run('scheme'=>'https','target'=>'127.0.0.1','port'=>port.to_s,
                                  'upstream_tls_name'=>'backend.test','domain'=>'backend.test',
                                  'upstream_ca_pem'=>Certificates.ca_pem)
        %w[1.1 2 3].each do |version|
          assert probe.dig(:protocols, version, :confirmed), probe[:protocols].inspect
        end
        refute probe.dig(:protocols, 'ws', :confirmed)
        headers = {'Connection'=>'keep-alive, Upgrade', 'Upgrade'=>'WebSocket'}
        %w[two three].each do |site|
          assert_equal "HTTP/1.1 #{site}.test", client.get('/', headers.merge('Host'=>"#{site}.test")).body
        end
        assert_equal 'HTTP/3.0 three.test', client.get('/', 'Host'=>'three.test', 'Upgrade'=>'websocket').body
        assert_equal 'HTTP/2.0 two.test', client.get('/', headers.merge('Host'=>'two.test', 'Upgrade'=>'other')).body
        assert_equal '403', client.get('/', headers.merge('Host'=>'denied.test')).code
        assert_equal '502', client.get('/', headers.merge('Host'=>'mismatch.test')).code
        assert_equal '502', client.get('/', 'Host'=>'mismatch.test').code
      end
    end
    Process.kill('QUIT', pid)
    Process.wait(pid)
    pid = nil
    protocols = File.foreach(Logbook.active).filter_map do |line|
      event = JSON.parse(line)
      event['scheme'] if event['scope'].start_with?('hosts:')
    end
    assert_equal %w[http1.1 http1.1 http1.1 http1.1-http1.1 http1.1-http1.1 http1.1-http1.1 http1.1-http2 http1.1-http2 http1.1-http3 http1.1-http3], protocols.sort
  ensure
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_live_angie_excludes_successful_upgrades_and_streams_from_http_latency
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    @checks = AccessListener.new
    listener = fixture_listener
    paths = %w[normal slow failed sse mjpeg ws ws-client]
    release = Queue.new
    backend = Thread.new do
      paths.size.times do
        socket = listener.accept
        begin
          path = socket.gets.split[1].delete_prefix('/')
          while (line = socket.gets) && line != "\r\n"; end
          case path
          when 'ws', 'ws-client'
            socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            release.pop
          when 'sse', 'mjpeg'
            type = path == 'sse' ? 'Text/Event-Stream; charset=utf-8' : 'multipart/x-mixed-replace; boundary=frame'
            socket.write("HTTP/1.1 200 OK\r\nContent-Type: #{type}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n")
            release.pop
            socket.write('ok')
          else
            sleep 0.1 if path == 'slow'
            status = path == 'failed' ? '400 Bad Request' : '200 OK'
            socket.write("HTTP/1.1 #{status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
          end
        ensure
          socket.close
        end
      end
    end
    host = Store.save('hosts', proxy_record.merge('login'=>'none', 'domains'=>['latency.test'],
                     'scheme'=>'http', 'force_ssl'=>false, 'port'=>listener.local_address.ip_port))
    Proxy.apply(bootstrap:true)
    file = "#{Proxy.directory}/nginx.conf"
    config = File.read(file)
    revision = config[/return 200 "([a-f0-9]{24})"/, 1]
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', file, '-g', 'daemon off;')
    Timeout.timeout(15) do
      sleep 0.01 until Proxy.serving?(revision)
      opened = {'stream'=>0, 'websocket'=>0}
      paths.each do |path|
        if %w[ws ws-client sse mjpeg].include?(path)
          kind = path.start_with?('ws') ? 'websocket' : 'stream'
          TCPSocket.open('127.0.0.1', Proxy.http_port) do |client|
            connection = kind == 'websocket' ? "Connection: Upgrade\r\nUpgrade: websocket\r\n" : "Connection: close\r\n"
            client.write("GET /#{path} HTTP/1.1\r\nHost: latency.test\r\n#{connection}\r\n")
            # The backend holds the response open. Counting must not wait
            # for a completed access log or HTTP duration sample.
            opened[kind] += 1
            loop do
              counts = AngieMetrics.read&.dig(:standing, kind)
              if counts && counts[:opened] == opened[kind]
                assert_equal 1, counts[:active]
                assert_equal opened[kind]-1, counts[:closed]
                break
              end
              sleep 0.01
            end
            if path == 'ws-client'
              assert_match(/\AHTTP\/1\.1 101 /, client.gets)
              client.close
            else
              release << true
              assert_match(/\AHTTP\/1\.1 #{kind == 'websocket' ? 101 : 200} /, client.read)
            end
            loop do
              counts = AngieMetrics.read&.dig(:standing, kind)
              break if counts && counts[:closed] == opened[kind] && counts[:active].zero?
              sleep 0.01
            end
            release << true if path == 'ws-client'
          end
        else
          headers = {'Host'=>'latency.test', 'Connection'=>'close'}
          headers.merge!('Upgrade'=>'websocket', 'Connection'=>'Upgrade') if path == 'failed'
          response = Net::HTTP.start('127.0.0.1', Proxy.http_port, nil) { |client| client.get("/#{path}", headers) }
          assert_equal path == 'failed' ? '400' : '200', response.code
        end
      end
      backend.value
      sample = AngieMetrics.read
      assert sample
      traffic = sample[:traffic].fetch("hosts:#{host['id']}")
      assert_equal [7,3], traffic.values_at(:requests,:timed_requests)
      assert_operator traffic[:duration_seconds], :>=, 0.08
      histograms = sample[:histograms]
      assert_equal 3, histograms.fetch('request')[:buckets].last
      assert_equal 3, histograms.fetch('upstream')[:buckets].last
      assert_equal %w[request upstream], histograms.keys.sort
      assert_equal({active:0,opened:2,closed:2}, sample[:standing]['websocket'])
      assert_equal({active:0,opened:2,closed:2}, sample[:standing]['stream'])
    end
    Process.kill('QUIT', pid)
    Process.wait(pid)
    pid = nil
    events = File.foreach(Logbook.active).filter_map do |line|
      event = JSON.parse(line)
      event if event['scope'] == "hosts:#{host['id']}"
    end
    assert_equal [0,0,0,1,1,1,1], events.map { |row| row['long_lived'] }
  ensure
    backend&.kill if backend&.alive?
    backend&.join
    listener&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_performance_settings_and_legacy_compatibility
    assert_equal 2, Proxy.workers({})
    assert_equal 1, Proxy.workers('worker_mode'=>'low_memory')
    assert_equal 3, Proxy.workers('worker_mode'=>'custom', 'worker_count'=>3)
    [{ 'worker_count'=>0 }, { 'worker_count'=>9 }, { 'worker_count'=>'2' },
     { 'worker_mode'=>'auto' }, { 'quic_gso'=>'on; return 200' }].each do |bad|
      assert_raises(Proxy::ConfigError) { Proxy.workers(bad) }
    end
    assert_equal '128k', Proxy.new_host.dig('tuning', 'client_body_buffer_size', 'value')
    assert_equal '120s', Proxy.new_host(websockets: false).dig('tuning', 'proxy_read_timeout', 'value')
    old = {'tuning'=>{'client_body_buffer_size'=>{'enabled'=>true,'value'=>'10m'},
                     'proxy_connect_timeout'=>{'enabled'=>true,'value'=>'3600s'}}}
    assert_includes Proxy.proxy_settings(old, {}), 'client_body_buffer_size 10m;'
    assert_includes Proxy.proxy_settings(old, {}), 'proxy_connect_timeout 3600s;'
    assert_includes Proxy.proxy_settings({'proxy_request_buffering'=>false}, {}), 'proxy_request_buffering off;'
    assert_raises(ArgumentError) { RamEvents.directives('acme_client local https://ca.test/directory;') }
    assert_raises(ArgumentError) { RamEvents.directives("server { acme local; }") }
    assert_equal "set $acme_example ok;", RamEvents.directives("set $acme_example ok;")
    Store.save('settings', Store.settings.merge('worker_mode'=>'low_memory', 'native_metrics'=>false,
                                               'tls_session_cache'=>true, 'quic_gso'=>true))
    Store.save('hosts', proxy_record.merge('force_ssl'=>true))
    config = Proxy.preview
    assert_includes config, 'worker_processes 1;'
    assert_includes config, 'ssl_session_cache shared:ysnp_tls:2m;'
    assert_includes config, 'quic_gso on;' if Proxy.http3_supported?
    refute_includes config, 'native_http_status'
    refute_includes config, 'metric_zone ysnp_protocol'
    refute_includes config, 'acme_client'
  end

  def test_bounded_keepalive_restricts_protocol_and_advanced_directives
    item = proxy_record.merge('id'=>1, 'login'=>'none', 'scheme'=>'http',
                              'proxy_redirect'=>false, 'upstream_keepalive'=>true)
    assert_includes Proxy.pool_configs([item], {}), 'keepalive 2;'
    assert_equal 'http://ysnp_pool_1_0/foo/', Proxy.pooled_target(item, 'http://127.0.0.1:9999/foo/', 0)
    [{'scheme'=>'https'}, {'proxy_redirect'=>true}, {'forward_auth'=>true},
     {'upstream_http_version'=>'2'}, {'advanced'=>'proxy_ssl_verify off;'}].each do |bad|
      assert_raises(Proxy::ConfigError) { Proxy.validate_keepalive!(item.merge(bad), {}) }
    end
    assert_raises(Proxy::ConfigError) { Proxy.validate_keepalive!(item, 'advanced_http'=>'proxy_set_header X-Test 1;') }
    assert_raises(Proxy::ConfigError) { Proxy.pool_configs((1..65).map { |id| item.merge('id'=>id) }, {}) }
  end

  def test_live_keepalive_reuses_only_the_selected_host_pool
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    @checks = AccessListener.new
    target = fixture_listener
    accepted = []
    workers = []
    Store.save('settings', Store.settings.merge('worker_mode'=>'low_memory'))
    %w[a b].each do |name|
      Store.save('hosts', proxy_record.merge('domains'=>["#{name}.test"], 'login'=>'none',
                'scheme'=>'http', 'target'=>'127.0.0.1/base', 'port'=>target.local_address.ip_port,
                'proxy_redirect'=>false, 'upstream_keepalive'=>true))
    end
    Proxy.apply(bootstrap:true)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;')
    acceptor = Thread.new do
      loop do
        peer = target.accept
        accepted << peer
        connection_id = accepted.size
        workers << Thread.new(peer, connection_id) do |socket, id|
          while (request = socket.gets)
            headers = {}
            while (line = socket.gets) && line != "\r\n"
              key, value = line.split(':', 2)
              headers[key.downcase] = value.to_s.strip
            end
            body = "#{id} #{request.split[1]} #{headers['host']}"
            socket.write("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\nConnection: keep-alive\r\n\r\n#{body}")
          end
        rescue IOError, SystemCallError
          nil
        ensure
          socket.close
        end
      end
    rescue IOError, SystemCallError
      nil
    end
    Timeout.timeout(10) do
      revision = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(revision)
      # Separate frontend sessions must still share a pool for one host.
      %w[a a b a].zip([1, 1, 2, 1]).each do |host, expected|
        response = Net::HTTP.new('127.0.0.1', Proxy.http_port, nil).get('/document', 'Host'=>"#{host}.test")
        assert_equal '200', response.code
        assert_equal "#{expected} /base/document #{host}.test", response.body
      end
      assert_equal 2, accepted.size
      histograms = AngieMetrics.read.fetch(:histograms)
      assert_equal 4, histograms.fetch("upstream")[:buckets].last
      assert_equal 4, histograms.fetch("request")[:buckets].last
    end
  ensure
    target&.close
    acceptor&.kill&.join
    accepted&.each { |peer| peer.close unless peer.closed? }
    workers&.each { |thread| thread.kill.join }
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_generated_proxy_settings
    item = Proxy.new_host
    config = Proxy.proxy_settings(item, {})
    Proxy::TUNING.each { |key,value| assert_includes config, "#{key} #{value};" }
    assert_includes config, 'proxy_redirect off;'
    assert_includes config, 'proxy_buffering off;'
    assert_includes config, 'proxy_request_buffering off;'
    refute_includes Proxy.proxy_settings(item.merge('proxy_request_buffering'=>true), {}), 'proxy_request_buffering'
    refute_includes Proxy.proxy_settings(item.except('proxy_request_buffering'), {}), 'proxy_request_buffering'
    refute_includes Proxy.proxy_settings(item, 'advanced'=>'proxy_request_buffering on;'), 'proxy_request_buffering'
    item['tuning']['send_timeout']['enabled'] = false
    item['advanced'] = "proxy_buffering on;"
    config = Proxy.proxy_settings(item, 'advanced'=>'proxy_read_timeout 30s;')
    refute_match(/\b(?:send_timeout|proxy_read_timeout|proxy_buffering) /, config)
    item['tuning']['send_timeout']['value'] = "1; return 200"
    assert_raises(Proxy::ConfigError) { Proxy.proxy_settings(item, {}) }
    assert_equal 'proxy_read_timeout 60s;', Proxy.proxy_settings({}, {})
  end

  def test_upload_limit_is_configurable_and_preserves_inherited_and_custom_limits
    host = Proxy.new_host
    limit = host['tuning'].fetch('client_max_body_size')
    assert_equal '100m', limit['value']
    assert_includes Proxy.proxy_settings(host, {}), 'client_max_body_size 100m;'
    limit['enabled'] = false
    refute_includes Proxy.proxy_settings(host, {}), 'client_max_body_size'
    limit['enabled'] = true
    limit['value'] = '2g'
    assert_includes Proxy.proxy_settings(host, {}), 'client_max_body_size 2g;'
    refute_includes Proxy.proxy_settings(host, 'advanced'=>'client_max_body_size 8m;'), 'client_max_body_size'
    refute_includes Proxy.proxy_settings(host.merge('advanced'=>'client_max_body_size 9m;'), {}), 'client_max_body_size'
    ['30s', '100m; return 200', '-1', ''].each do |value|
      limit['value'] = value
      assert_raises(Proxy::ConfigError) { Proxy.proxy_settings(host, {}) }
    end
    host['tuning'].delete('client_max_body_size')
    refute_includes Proxy.proxy_settings(host, {}), 'client_max_body_size'
  end

  def test_management_host_is_an_explicit_admin_only_destination
    admin = Store.save('users', 'enabled'=>true, 'admin'=>true, 'username'=>'operator')
    manager = Store.save('users', 'enabled'=>true, 'username'=>'manager')
    original = Store.save('hosts', proxy_record.merge('manager_ids'=>[manager['id']], 'login'=>'none'))
    change = {'id'=>original['id'], 'type'=>'management'}
    Proxy.stub(:apply,true) do
      assert_raises(Management::Forbidden) { Management.save('hosts',change.dup,manager) }
      assert_raises(ArgumentError, Sequel::DatabaseError) { Management.save('hosts',change.dup,admin) }
      console = Management.save('hosts',change.merge('manager_ids'=>[], 'force_ssl'=>false),admin)
      assert console['force_ssl']
      refute console.key?('target')
      refute console.key?('port')
      refute Management.permitted?(manager,'hosts',console)
      refute Management.permitted?(manager,'hosts',console.merge('manager_ids'=>[manager['id']]))
      [{'domains'=>['*.example.test']}, {'domains'=>['example.test/console']},
       {'domains'=>%w[a.test b.test]}, {'advanced'=>'return 200;'}, {'locations'=>[{'path'=>'/'}]}].each do |override|
        assert_raises(Proxy::ConfigError) { Proxy.validate_console!(console.merge(override)) }
      end
      Store.save('settings',Store.settings.merge('management_domain'=>'other.test'))
      assert_raises(Proxy::ConfigError) { Proxy.preview }
      Store.save('settings',Store.settings.merge('management_domain'=>console['domains'].first))
      config = Proxy.preview
      assert_includes config, 'auth_request_set $console_ip $upstream_http_x_gate_client;'
      locations = Proxy.management_locations(console)
      assert_equal 3, locations.scan('auth_request /_nrg/check;').size
      assert_equal 3, locations.scan('try_files /_never_exists @console;').size
      assert_equal 1, locations.scan('proxy_set_header X-Gate-IP $console_ip;').size
      assert_equal 2, locations.scan('client_max_body_size 32k;').size
      refute_includes config, "set $gate_log_scope hosts:#{console['id']};"
      assert_nil LocationPolicy.resolve(console, nil)
      selector = LocationPolicy.selector(console, 0)
      assert_equal console, LocationPolicy.resolve(console, selector)
      assert_nil LocationPolicy.resolve(console.merge('type'=>'proxy'), selector)
      assert_nil LocationPolicy.resolve(console.merge('default_rule'=>'deny'), selector)
    end
  end

  def test_structured_fields_cannot_introduce_directives
    %w[localhost; localhost$arg_test !server].each do |bad|
      assert_raises(ArgumentError) { Proxy.host(bad) }
    end
    assert_raises(ArgumentError) { Proxy.upstream(proxy_record.merge('scheme'=>'file')) }
    assert_raises(ArgumentError) { Proxy.upstream(proxy_record.merge('target'=>"host/;\nfoo")) }
    assert_raises(ArgumentError) { Proxy.redirect('redirect_url'=>'https://target;$request_uri') }
    assert_raises(ArgumentError) { Proxy.path('/";}') }
    refute_equal Proxy.tls(nil, admin: true), Proxy.tls(nil)
    assert_equal 'http://[::1]:9999', Proxy.upstream(proxy_record.merge('target'=>'::1'))
    assert_equal '*.example.test', Proxy.host('*.example.test', wildcard: true)
    assert_equal 'return 301 $scheme://target$request_uri;', Proxy.redirect('redirect_url'=>'$scheme://target','preserve_path'=>true)
    assert_equal 'return 302 https://target/base/$request_uri;', Proxy.redirect('redirect_url'=>'https://target/base/','redirect_code'=>302,'preserve_path'=>true)
  end

  def test_source_paths_are_separate_from_hostnames
    assert_equal({'app.example.test'=>['/A', '/b']},
      Proxy.sources(proxy_record.merge('domains'=>%w[APP.example.test/A/ app.example.test/b])))
    %w[/../x /a/. /a//b /_gate/login /_nrg/check /.well-known/acme-challenge/x /a%2fb /a?b /a;].each do |bad|
      assert_raises(ArgumentError) { Proxy.sources(proxy_record.merge('domains'=>["app.example.test#{bad}"])) }
    end
    assert_raises(ArgumentError) { Proxy.sources(proxy_record.merge('domains'=>%w[a.test/a a.test/a/b])) }
    assert_raises(ArgumentError) { Proxy.sources(proxy_record.merge('type'=>'redirect','domains'=>['a.test/a'])) }
  end

  def test_metrics_has_an_independent_http_only_listener
    ENV.delete('NRG_METRICS_PORT')
    assert_equal 82, Proxy.metrics_port
    assert_includes Proxy.metrics_server, 'listen 82 default_server;'
    refute_includes Proxy.metrics_server, 'ssl'
    ENV['NRG_METRICS_PORT'] = ENV.fetch('NRG_ADMIN_PORT')
    assert_raises(ArgumentError) { Proxy.validate_streams([]) }
  end

  def test_public_routes_use_separate_private_sockets_and_never_grant_admin_scope
    ENV.delete('NRG_PUMA_PORT')
    ENV.delete('NRG_PUBLIC_PORT')
    ENV.delete('NRG_CHECK_PORT')
    host = Store.save('hosts', proxy_record)
    stream = Store.save('streams', 'auth_domain'=>'stream.example.test', 'login'=>'gui',
                        'tcp'=>true, 'incoming_port'=>27777, 'port'=>2222, 'target'=>'127.0.0.1')
    config = Proxy.preview
    assert_includes config, "scgi_pass unix:#{Store.data}/run/public.sock;"
    assert_includes config, "scgi_pass unix:#{Store.data}/run/checks.sock;"
    assert_includes config, "upstream gate { server unix:#{Store.data}/run/management.sock; }"
    refute_includes config, "/run/app.sock"
    assert_includes config, "scgi_param GATE_SCOPE hosts:#{host['id']};"
    assert_includes config, "scgi_param GATE_SCOPE streams:#{stream['id']};"
    assert_includes config, 'scgi_param GATE_SCOPE global;'
    refute_includes config, 'scgi_param GATE_SCOPE admin;'
    refute_includes config, 'proxy_pass http://gate/_gate/check;'
    management = Proxy.management(Store.settings)
    assert_equal 3, management.scan('proxy_pass http://gate;').size
    assert_equal 3 + config.scan('proxy_set_header X-Gate-Scope acme;').size, config.scan('proxy_pass http://gate;').size
    assert_match %r{location /login \{\s+client_max_body_size 32k;}, management
    assert_match %r{location /_gate/ \{\s+client_max_body_size 32k;}, management
    assert_includes config, 'scgi_param HAS_QUERY $is_args;'
    assert_includes config, 'proxy_pass http://gate/metrics;'
    assert_equal config.scan('scgi_pass unix:').size, config.scan('scgi_pass_request_headers off;').size
    assert_equal config.scan('scgi_pass unix:').size, config.scan('scgi_param HTTP_HOST "";').size
    checks = config.scan(/location = \/_nrg\/(?:check|global) \{([^}]+)\}/).flatten
    refute_empty checks
    checks.each do |block|
      assert_includes block, "scgi_pass unix:#{Store.data}/run/checks.sock;"
      assert_includes block, 'scgi_pass_request_body off;'
      refute_match(/scgi_param (?:METHOD|PATH_INFO|HOST|ORIGIN) /, block)
    end
  end

  def test_domains_and_ports_must_be_unambiguous
    Store.save('hosts', proxy_record)
    Store.save('hosts', proxy_record.merge('domains'=>['APP.example.test']))
    assert_raises(ArgumentError) { Proxy.preview }
    row = { 'tcp'=>true, 'port'=>1234, 'target'=>'localhost', 'incoming_port'=>Proxy.admin_port }
    assert_raises(ArgumentError) { Proxy.validate_streams([row]) }
    assert_raises(ArgumentError) { Proxy.validate_streams([row.merge('incoming_port'=>Proxy.metrics_port)]) }
    row['incoming_port'] = 25000
    assert_raises(ArgumentError) { Proxy.validate_streams([row, row]) }
    Proxy.validate_streams([row, row.merge('tcp'=>false, 'udp'=>true)])
  end

  def test_proxy_defaults_respect_only_explicit_http_overrides
    old_root = RamEvents.root
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    RamEvents.start
    Store.save('hosts', proxy_record)
    custom = <<~ANGIE
      # proxy_max_temp_file_size 8m;
      # proxy_headers_hash_max_size 2048;
      map $host $custom_label { default "a; proxy_max_temp_file_size 2m;"; }
      server { listen 127.0.0.1:#{Proxy.http_port}; server_name other.example.test; proxy_max_temp_file_size 1m; proxy_headers_hash_bucket_size 256; }
    ANGIE
    Store.save('settings', Store.settings.merge('advanced_http'=>custom))
    Proxy.apply(bootstrap: true)
    config = File.read("#{Proxy.directory}/nginx.conf")
    assert_includes config, "proxy_temp_path #{RuntimeDirectory.events}/proxy;"
    assert_includes config, 'proxy_max_temp_file_size 0;'
    assert_includes config, 'proxy_headers_hash_max_size 1024;'
    assert_includes config, 'proxy_headers_hash_bucket_size 128;'
    assert_includes config, custom.strip
    report, status = Open3.capture2e('angie', '-e', 'stderr', '-t', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf')
    assert status.success?, report
    refute_includes report, 'could not build optimal proxy_headers_hash'

    custom += "keepalive_timeout 12; proxy_max_temp_file_size 16m; proxy_headers_hash_max_size 4096;"
    Store.save('settings', Store.settings.merge('advanced_http'=>custom))
    Proxy.apply(bootstrap: true)
    config = File.read("#{Proxy.directory}/nginx.conf")
    refute_includes config, 'proxy_max_temp_file_size 0;'
    assert_includes config, 'proxy_max_temp_file_size 16m;'
    refute_includes config, 'proxy_headers_hash_max_size 1024;'
    assert_includes config, 'proxy_headers_hash_max_size 4096;'
    assert_includes config, 'proxy_headers_hash_bucket_size 128;'
    assert_includes config, "proxy_temp_path #{RuntimeDirectory.events}/proxy;"
  ensure
    RamEvents.instance_variable_set(:@root, old_root)
  end

  def test_large_proxied_response_to_a_paused_reader_does_not_spill
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    start_public
    target = fixture_listener
    Store.save('hosts', proxy_record.merge('login'=>'none', 'port'=>target.local_address.ip_port))
    Proxy.apply(bootstrap: true)
    error_log = "#{Proxy.directory}/test-stderr.log"
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf',
                '-g', 'daemon off;', err: error_log)
    chunk = 'x' * 65_536
    chunks = 128
    sender = Thread.new do
      peer = target.accept
      request = +''
      request << peer.readpartial(4096) until request.include?("\r\n\r\n")
      peer.write("HTTP/1.1 200 OK\r\nContent-Length: #{chunks * chunk.bytesize}\r\nConnection: close\r\n\r\n")
      chunks.times { peer.write(chunk) }
    ensure
      peer&.close
    end
    Timeout.timeout(15) do
      version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(version)
      TCPSocket.open('127.0.0.1', Proxy.http_port) do |client|
        client.write("GET /large HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n")
        assert_match %r{\AHTTP/1\.1 200 }, client.gets
        client.gets("\r\n\r\n")
        sleep 0.15 # Fill the downstream socket while the upstream writes at full speed.
        assert chunks.times.all? { client.read(chunk.bytesize) == chunk }, 'Unexpected or truncated proxy response'
        assert_nil client.read(1)
      end
      sender.value
      refute_match(/buffered to a temporary file/i, File.read(error_log))
    end
  ensure
    sender&.kill&.join
    target&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_real_angie_reloads_and_authorizes_before_redirecting
    Store.save('settings', Store.settings.merge('blocked_response'=>'403'))
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    Store.save('hosts', proxy_record.merge('cache'=>true, 'locations'=>[{'path'=>'/media', 'target'=>'127.0.0.1/files', 'port'=>8888}]))
    list = Store.save('user_lists', 'name'=>'Visitors', 'type'=>'local', 'enabled'=>true)
    member = Store.save('members', 'list_id'=>list['id'], 'enabled'=>true, 'username'=>'sample')
    dead = Store.save('hosts', proxy_record.merge('domains'=>['dead.example.test'], 'type'=>'dead',
                                                 'login'=>'gui', 'user_list_ids'=>[list['id']]))
    redirect = Store.save('hosts', proxy_record.merge('domains'=>['redirect.example.test'], 'type'=>'redirect',
                                                      'login'=>'none', 'redirect_url'=>'https://target.test/'))
    Store.save('streams', {'tcp'=>true, 'incoming_port'=>27777, 'port'=>2222, 'target'=>'127.0.0.1',
                           'login'=>'gui', 'auth_domain'=>'stream.example.test', 'enabled'=>true})
    start_public
    Proxy.apply(bootstrap: true)
    # No public access check or portal page may connect to management HTTP.
    management = TCPServer.new('127.0.0.1', ENV['NRG_PUMA_PORT'].to_i)
    # This fixture deliberately triggers oversized bodies and missing upstreams.
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf',
                '-g', 'daemon off;', err: "#{Proxy.directory}/test-stderr.log")
    Timeout.timeout(10) do
      version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(version)
      Proxy.apply
      plain = Net::HTTP.new('127.0.0.1', Proxy.http_port, nil)
      assert_equal '404', private_response(plain.get('/_gate/auth.js', 'Host'=>'redirect.example.test')).code
      %w[deny allow].each do |rule|
        Store.save('hosts', redirect.merge('default_rule'=>rule))
        response = private_response(plain.get('/original', 'Host'=>'redirect.example.test'))
        assert_equal(rule == 'deny' ? '403' : '301', response.code)
      end
      tls = %w[dead stream].map do |host|
        client = Net::HTTP.new("#{host}.example.test", Proxy.https_port, nil)
        client.ipaddr = '127.0.0.1'
        client.use_ssl = true
        client.verify_mode = OpenSSL::SSL::VERIFY_NONE
        page = client.get('/_gate/login', 'X-Gate-Scope'=>'admin', 'X-Gate-Check'=>'1')
        assert_equal '200', page.code
        assert_includes page.body, 'id="password"'
        refute_includes page.body, 'Initial setup'
        assert_equal '200', client.get('/_gate/auth.js').code
        csrf = page['Set-Cookie'][/__Host-csrf=([a-f0-9]{64})/, 1]
        refute_nil csrf
        headers = {'Cookie'=>"__Host-csrf=#{csrf}", 'X-CSRF-Token'=>csrf,
                   'Content-Type'=>'application/x-www-form-urlencoded', 'Origin'=>'https://other.example.test'}
        form = URI.encode_www_form('operation'=>'/_gate/login', '_form'=>login_form_token(page))
        assert_equal '403', client.post('/_gate/challenge', form, headers).code
        headers['Origin'] = "https://#{host}.example.test:#{Proxy.https_port}"
        challenge = client.post('/_gate/challenge', form, headers)
        assert_equal '200', challenge.code
        assert_equal %w[id public_key], JSON.parse(challenge.body).keys.sort
        assert_equal '413', client.post('/_gate/login', 'x' * 40_960).code
        client
      end
      scope = "hosts:#{dead['id']}"
      session = Identity.issue(scope, dead, member)
      cookie = {'Cookie'=>"__Host-s_#{Identity.digest(scope)[0,12]}=#{session}"}
      assert_equal '303', tls.first.get('/').code
      assert_equal '404', tls.first.get('/', cookie).code
      assert_nil IO.select([management], [], [], 0)
      @public.stop
      @public = nil
      # Active sessions still work while the login pages are unavailable.
      assert_equal '303', tls.first.get('/').code
      assert_equal '404', tls.first.get('/', cookie).code
      assert_equal '301', plain.get('/original', 'Host'=>'redirect.example.test').code
      tls.each do |client|
        assert_includes %w[500 502 503], private_response(client.get('/_gate/login')).code
      end
      @checks.stop
      @checks = nil
      # Even a valid session cannot bypass a missing access listener.
      [tls.first.get('/', cookie), plain.get('/original', 'Host'=>'redirect.example.test')].each do |response|
        assert_includes %w[403 500 502 503], private_response(response).code
      end
      assert_nil IO.select([management], [], [], 0)
      entry = File.foreach("#{Proxy.directory}/access.log").map { |line| JSON.parse(line) }.find { |r| r['scope'] == "hosts:#{redirect['id']}" }
      assert_equal "hosts:#{redirect['id']}", entry.fetch('scope')
      assert_kind_of Integer, entry.fetch('bytes')
      refute entry.key?('uri')
      file = "#{Proxy.directory}/nginx.conf"
      before = File.read(file)
      Store.save('hosts', redirect.merge('advanced'=>'invalid_nginx_directive;'))
      assert_raises(Proxy::ConfigError) { Proxy.apply }
      assert_equal before, File.read(file)
    end
  ensure
    management&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_only_http01_reaches_the_challenge_destination
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    start_public
    start_challenges
    listeners = %w[application challenge].to_h { |name| [name, fixture_listener] }
    requests = Queue.new
    workers = listeners.map do |name, server|
      Thread.new do
        loop do
          client = server.accept
          first = client.gets
          while (line = client.gets)
            break if line == "\r\n"
          end
          path = first.split[1]
          requests << [name, path]
          if path.end_with?('/missing')
            client.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
          elsif path.end_with?('/redirect')
            client.write("HTTP/1.1 301 Moved Permanently\r\nLocation: http://device.example.test:80/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
          else
            client.write("HTTP/1.1 200 OK\r\nContent-Length: #{name.size}\r\nConnection: close\r\n\r\n#{name}")
          end
          client.close
        end
      end
    end
    cert = Certificates.issue('type'=>'self_signed', 'domains'=>%w[plain.example.test secure.example.test])
    %w[plain secure].each do |label|
      Store.save('hosts', proxy_record.merge('domains'=>["#{label}.example.test"], 'login'=>'none',
        'force_ssl'=>label == 'secure', 'certificate_id'=>cert.fetch('id'), 'target'=>'127.0.0.1/app',
        'port'=>listeners['application'].local_address.ip_port, 'acme_passthrough'=>true,
        'acme_port'=>listeners['challenge'].local_address.ip_port))
    end
    Store.save('hosts', 'domains'=>['local.example.test'], 'type'=>'dead', 'enabled'=>true)
    Proxy.apply(bootstrap: true)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;')
    Timeout.timeout(10) do
      version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(version)
      deny = Store.save('lists', 'name'=>'deny', 'type'=>'ip', 'entries'=>['127.0.0.1'], 'enabled'=>true)
      token = '/.well-known/acme-challenge/valid-Token_123'
      %w[plain secure].each do |label|
        domain = "#{label}.example.test"
        http = Net::HTTP.new(domain, Proxy.http_port, nil)
        https = Net::HTTP.new(domain, Proxy.https_port, nil)
        http.ipaddr = https.ipaddr = '127.0.0.1'
        https.use_ssl = true
        https.verify_mode = OpenSSL::SSL::VERIFY_NONE
        Store.save('settings', Store.settings.merge('global_ids'=>[deny['id']]))
        HttpChallenge.with_token(domain, 'valid-Token_123', 'local-proof') do
          assert_equal 'local-proof', http.get(token).body
          assert_equal '200', http.head(token).code
        end
        assert_equal 'challenge', http.get(token).body
        Store.save('settings', Store.settings.merge('global_ids'=>[]))
        assert_equal ['challenge', token], requests.pop
        assert_equal '404', https.get(token).code
        assert_equal '404', http.get(token, 'Host'=>'local.example.test').code
        missing = token.sub('valid-Token_123', 'missing')
        assert_equal '404', http.get(missing).code
        assert_equal ['challenge', missing], requests.pop
        redirect = token.sub('valid-Token_123', 'redirect')
        response = http.get(redirect)
        assert_equal ['challenge', redirect], requests.pop
        assert_equal '301', response.code
        assert_equal 'http://device.example.test:80/', response['Location']
        assert_equal '301', https.get('/redirect').code
        assert_equal ['application', '/app/redirect'], requests.pop
        ['/', '/path?a=1', '/.well-known/other'].each do |path|
          if label == 'secure'
            assert_equal '301', http.get(path).code
          else
            assert_equal 'application', http.get(path).body
            assert_equal ['application', "/app#{path}"], requests.pop
          end
          assert_equal 'application', https.get(path).body
          assert_equal ['application', "/app#{path}"], requests.pop
        end
        assert requests.empty?
      end
      Process.kill('QUIT', pid)
      Process.wait(pid)
      pid = nil
      rows = File.readlines(Logbook.active).filter_map do |line|
        refute_match(/valid-Token_123|local-proof/, line)
        event = JSON.parse(line)
        next unless event['source'].start_with?('acme-')
        assert_match LiveTraffic::ANGIE_LINE, line
        event.values_at('source', 'status', 'scheme', 'method')
      end
      expected = [
        ['acme-ruby', 200, 'http1.1', 'GET'],
        ['acme-ruby', 200, 'http1.1', 'HEAD'],
        ['acme-passthrough', 200, 'http1.1-http1.1', 'GET'],
        ['acme-missing', 404, 'http1.1', 'GET'],
        ['acme-passthrough', 404, 'http1.1-http1.1', 'GET'],
        ['acme-passthrough', 301, 'http1.1-http1.1', 'GET']
      ]
      assert_equal (expected * 2).tally, rows.tally
    end
  ensure
    workers&.each(&:kill)
    workers&.each(&:join)
    listeners&.each_value(&:close)
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_api_login_body_and_bearer_through_unauthenticated_proxy
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    start_public
    target = fixture_listener
    hosts = {'pass.example.test'=>true, 'strip.example.test'=>false}
    hosts.each do |name, forward|
      Store.save('hosts', proxy_record.merge('domains'=>[name], 'login'=>'none', 'force_ssl'=>true,
        'port'=>target.local_address.ip_port, 'forward_auth'=>forward))
    end
    Proxy.apply(bootstrap: true)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;')
    backend = Thread.new do
      loop do
        peer = target.accept
        headers = peer.gets("\r\n\r\n")
        method, path = headers.lines.first.split
        body = peer.read(headers[/^Content-Length: (\d+)/i, 1].to_i)
        result = [method, path, body, headers[/^Authorization: ([^\r\n]+)/i, 1]]
        result << headers[/^Cookie: ([^\r\n]+)/i, 1] if path == '/api/auth'
        reply = JSON.generate(result)
        peer.write("HTTP/1.1 200 OK\r\nContent-Length: #{reply.bytesize}\r\nConnection: close\r\n\r\n#{reply}")
      ensure
        peer&.close
      end
    end
    Timeout.timeout(10) do
      version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(version)
      payload = '{"username":"demo", "password":"fixture"}'
      hosts.each do |name, forward|
        client = Net::HTTP.new(name, Proxy.https_port, nil)
        client.ipaddr = '127.0.0.1'
        client.use_ssl = true
        client.verify_mode = OpenSSL::SSL::VERIFY_NONE
        client.start do |http|
          assert_equal ['GET', '/', '', nil], JSON.parse(http.get('/').body)
          # A backend's own login must work independently of the portal.
          @public&.stop
          @public = nil
          login = http.post('/api/auth', payload, 'Content-Type'=>'application/json', 'Cookie'=>'app=fixture')
          assert_equal '200', login.code
          assert_equal ['POST', '/api/auth', payload, nil, 'app=fixture'], JSON.parse(login.body)
          api = http.get('/api/endpoints', 'Authorization'=>'Bearer fixture')
          assert_equal ['GET', '/api/endpoints', '', forward ? 'Bearer fixture' : nil], JSON.parse(api.body)
        end
      end
    end
  ensure
    backend&.kill&.join
    target&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_angie_public_basic_and_gui_boundaries
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    Store.save('settings', Store.settings.merge('login_delay'=>2, 'blocked_response'=>'403', 'default_site'=>'404'))
    start_public
    target = fixture_listener
    start_challenges
    app = upload = nil
    password = SecureRandom.hex(16)
    list = Store.save('user_lists', 'name'=>'Visitors', 'type'=>'local', 'enabled'=>true)
    Store.save('members', 'list_id'=>list['id'], 'enabled'=>true, 'username'=>'sample', 'password_hash'=>Identity.password_hash(password))
    %w[basic gui].each do |login|
      Store.save('hosts', proxy_record.merge('tuning'=>Proxy.new_host['tuning'], 'domains'=>["#{login}.example.test"], 'login'=>login,
                                             'port'=>target.local_address.ip_port, 'user_list_ids'=>[list['id']]))
    end
    Store.save('hosts', proxy_record.merge('tuning'=>Proxy.new_host['tuning'], 'domains'=>['upload.example.test'],
      'login'=>'basic', 'port'=>target.local_address.ip_port, 'user_list_ids'=>[list['id']], 'proxy_request_buffering'=>false))
    Store.save('hosts', proxy_record.merge(Proxy.new_host).merge('domains'=>['device.example.test/sub'],
      'target'=>'127.0.0.1/base', 'scheme'=>'https', 'port'=>5001, 'login'=>'gui',
      'acme_passthrough'=>true, 'acme_port'=>target.local_address.ip_port, 'user_list_ids'=>[list['id']]))
    Store.save('hosts', proxy_record.merge('domains'=>['force.example.test'], 'type'=>'dead', 'login'=>'none', 'force_ssl'=>true))
    Proxy.apply(bootstrap: true)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;')
    Timeout.timeout(16) do
      version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(version)
      app = Thread.new do
        client = target.accept
        headers = +''
        headers << client.readpartial(4096) until headers.include?("\r\n\r\n")
        client.write("HTTP/1.1 200 OK\r\nServer: Private\r\nX-Powered-By: Private\r\nX-AspNet-Version: 0\r\nVia: Private\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        client.close
        headers
      end
      %w[gui basic basic].each_with_index do |login, i|
        http = Net::HTTP.new("#{login}.example.test", Proxy.https_port, nil)
        http.ipaddr = '127.0.0.1'
        http.use_ssl = true
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE # ephemeral self-signed fixture
        req = Net::HTTP::Get.new('/')
        req['Cookie'] = "__Host-s_#{Identity.digest('admin')[0,12]}=test; safe=yes"
        req.basic_auth('sample', password) if i == 2
        before = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        response = private_response(http.request(req))
        assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - before, :<, 1.8 if i == 1
        assert_equal %w[303 401 200][i], response.code
        assert_match(%r{/_gate/login$}, response['Location']) if i.zero?
        assert_match(/Basic realm="Restricted"/, response['WWW-Authenticate']) if i == 1
      end
      refute_match(/Authorization|__Host-s_/, app.value)
      assert_includes app.value, 'Cookie: safe=yes'

      # Portal body limits and body-free auth subrequests must not truncate uploads.
      # Larger than the Angie default 1 MiB, below the configured proxy limit.
      payload = 'x' * (2 * 1024 * 1024)
      upload = Thread.new do
        peer = target.accept
        peer.gets("\r\n\r\n")
        data = peer.read(payload.bytesize)
        peer.write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        data
      ensure
        peer&.close
      end
      client = Net::HTTP.new('basic.example.test', Proxy.https_port, nil)
      client.ipaddr = '127.0.0.1'
      client.use_ssl = true
      client.verify_mode = OpenSSL::SSL::VERIFY_NONE
      request = Net::HTTP::Post.new('/upload')
      request.basic_auth('sample', password)
      request.body = payload
      assert_equal '204', client.request(request).code
      assert payload == upload.value, 'Proxied upload was modified or truncated'

      streaming = Net::HTTP.new('upload.example.test', Proxy.https_port, nil)
      streaming.ipaddr = '127.0.0.1'
      streaming.use_ssl = true
      streaming.verify_mode = OpenSSL::SSL::VERIFY_NONE
      assert_equal '401', streaming.post('/upload', 'denied').code
      refute target.wait_readable(0), 'Denied streaming request reached upstream'
      upload = Thread.new do
        peer = target.accept
        peer.gets("\r\n\r\n")
        data = peer.read(payload.bytesize)
        peer.write("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        data
      ensure
        peer&.close
      end
      streamed_request = Net::HTTP::Post.new('/upload')
      streamed_request.basic_auth('sample', password)
      streamed_request.body = payload
      assert_equal '204', streaming.request(streamed_request).code
      assert payload == upload.value, 'Streamed upload was modified or truncated'

      failed = Net::HTTP::Get.new('/')
      failed.basic_auth('sample', 'invalid')
      before = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      denied = client.request(failed)
      assert_equal '401', denied.code
      assert_match(/Basic realm="Restricted"/, denied['WWW-Authenticate'])
      assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - before, :>=, 1.9

      wrong_scheme = Net::HTTP.new('127.0.0.1', Proxy.admin_port, nil)
      error = private_response(wrong_scheme.get('/'))
      assert_equal '400', error.code
      assert_equal 'Request failed', error.body
      http = Net::HTTP.new('127.0.0.1', Proxy.http_port, nil)
      assert_equal '404', private_response(http.get('/')).code
      assert_equal '404', private_response(http.get('/_nrg/request-error')).code
      assert_equal '404', private_response(http.get('/_nrg/invalid-request')).code
      # Invalid request lines close silently even before a URI exists.
      TCPSocket.open('127.0.0.1', Proxy.http_port) do |socket|
        socket.write("GET\r\n\r\n")
        assert_empty socket.read
      end
      challenge = '/.well-known/acme-challenge/test-token'
      headers = {'Host'=>'device.example.test', 'Cookie'=>'secret=private', 'Authorization'=>'Bearer private'}
      HttpChallenge.with_token('device.example.test', 'test-token', 'test-response') do
        assert_equal '404', http.get(challenge).code
        response = http.get(challenge, headers)
        assert_equal 'test-response', response.body
        assert_nil response['Set-Cookie']
        assert_equal '200', http.head(challenge, headers).code
        refute target.wait_readable(0)
      end
      token = "#{challenge}_2"
      assert_equal '404', http.get("#{token}?x", headers).code
      assert_equal '404', http.get("#{token}/other", headers).code
      assert_equal '404', http.post(token, 'x', headers).code
      assert_equal '404', http.get(token, 'Host'=>'force.example.test').code
      assert_equal '301', http.get('/sub', headers).code
      device = Thread.new do
        client = target.accept
        request = +''
        request << client.readpartial(4096) until request.include?("\r\n\r\n")
        client.write("HTTP/1.1 200 OK\r\nContent-Length: 6\r\nX-Gate-Block: global_block\r\nSet-Cookie: test=1\r\nConnection: close\r\n\r\ndevice")
        client.close
        request
      end
      response = http.get(token, headers)
      assert_equal 'device', response.body
      assert_nil response['Set-Cookie']
      assert_nil response['X-Gate-Block']
      assert_includes device.value, "GET #{token} "
      assert_includes device.value, 'Host: device.example.test'
      refute_match(/private|Cookie:|Authorization:/i, device.value)
      assert_equal '308', private_response(http.get('/', 'Host'=>'gui.example.test')).code
      upgrade = private_response(http.get('/a%20b?r=2', 'Host'=>'force.example.test'))
      assert_equal '301', upgrade.code
      assert_equal "https://force.example.test:#{Proxy.https_port}/a%20b?r=2", upgrade['Location']
      Store.save('settings', Store.settings.merge('default_site'=>'welcome'))
      Proxy.apply
      assert_includes private_response(http.get('/')).body, 'Welcome'
      Store.save('settings', Store.settings.merge('default_site'=>'html','default_html'=>'<b>$uri</b>'))
      Proxy.apply
      assert_equal '<b>$uri</b>', http.get('/unknown').body
      Store.save('settings', Store.settings.merge('default_site'=>'redirect','default_redirect_url'=>'https://target.test/'))
      Proxy.apply
      assert_equal 'https://target.test/', http.get('/').fetch('location')
      blocked = Store.save('lists', 'name'=>'deny', 'type'=>'ip', 'entries'=>['127.0.0.1'], 'enabled'=>true)
      Store.save('settings', Store.settings.merge('global_ids'=>[blocked['id']]))
      assert_equal '403', private_response(http.get('/')).code
      assert_equal '403', http.get('/', 'Host'=>'gui.example.test').code
      force = {'Host'=>'force.example.test', 'X-Gate-Passthrough'=>'1'}
      HttpChallenge.with_token('force.example.test', 'test-token', 'local') do
        assert_equal 'local', http.get(challenge, force).body
        assert_equal '403', http.get(token, force).code
      end
      assert_equal '403', http.get(challenge, force).code
      HttpChallenge.with_token('device.example.test', 'test-token', 'test-response') do
        assert_equal 'test-response', http.get(challenge, headers).body
        Feeds.update('cloudflare', ['127.0.0.1/32'], 3600)
        Store.save('lists', blocked.merge('entries'=>['203.0.113.12']))
        visitor = {'CF-Connecting-IP'=>'203.0.113.12'}
        assert_equal '403', http.get('/', visitor).code
        assert_equal '403', http.get('/', visitor.merge('Host'=>'force.example.test')).code
        assert_equal 'test-response', http.get(challenge, headers.merge(visitor)).body
        refute target.wait_readable(0)
      end
      @puma.stop(true)
      @puma = nil
      assert_equal '502', http.get(token, headers).code
      refute target.wait_readable(0), 'Management failure must not trigger device passthrough'
    end
  ensure
    app&.kill&.join
    upload&.kill&.join
    target&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_custom_locations_real_angie_overrides_and_stale_configuration
    Store.save('settings', Store.settings.merge('blocked_response'=>'403'))
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    start_public
    target = fixture_listener
    credentials = SecureRandom.hex(16)
    visitors = Store.save('user_lists', 'name'=>'Visitors', 'type'=>'local', 'enabled'=>true)
    member = Store.save('members', 'list_id'=>visitors['id'], 'enabled'=>true, 'username'=>'sample',
                          'password_hash'=>Identity.password_hash(credentials))
    network = Store.save('lists', 'name'=>'Fixture', 'type'=>'network', 'enabled'=>true, 'entries'=>['127.0.0.1'])
    upstream = { 'target'=>'127.0.0.1', 'port'=>target.local_address.ip_port }
    basic = { 'login'=>'basic', 'user_list_ids'=>[visitors['id']], 'forward_auth'=>false }
    routes = [
      { 'path'=>'/inherit/' },
      { 'path'=>'/basic/', 'access'=>basic },
      { 'path'=>'/basic/forward/', 'access'=>basic.merge('forward_auth'=>true),
        'advanced'=>'proxy_set_header X-Upstream "$forward_scheme://$server:$port";' },
      { 'path'=>'/network/', 'access'=>{ 'login'=>'none', 'default_rule'=>'deny', 'allow_ids'=>[network['id']] } },
      { 'path'=>'/hidden/', 'access'=>{ 'login'=>'none', 'default_rule'=>'deny' } },
      { 'path'=>'/unresolved/', 'access'=>{ 'blocked'=>true } }
    ].map { |r| r.merge(upstream) }
    record = proxy_record.merge(upstream).merge('locations'=>routes, 'login'=>'none',
      'advanced'=>'set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP;')
    public_host = Store.save('hosts', record)
    Store.save('hosts', record.merge('domains'=>%w[path.test/Sub1/sub2 path.test/alt root.test],
                                     'target'=>'127.0.0.1/inside/app'))
    Store.save('hosts', record.merge('domains'=>['strip.test/prefix']))
    Store.save('hosts', record.merge('domains'=>['portal.example.test'], 'login'=>'gui'))
    Proxy.apply(bootstrap: true)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;')
    upstream_thread = Thread.new do
      loop do
        peer = target.accept
        headers = +''
        headers << peer.readpartial(4096) until headers.include?("\r\n\r\n")
        flags = []
        flags << headers.lines.first.split[1] if headers.match?(/^Host: (path|root|strip)\.test/i)
        flags << 'credentials' if headers.match?(/^Authorization:/i)
        flags << 'alias' if headers.include?("X-Upstream: http://127.0.0.1:#{target.local_address.ip_port}")
        flags << 'internal' if headers.match?(/^X-Gate-/i)
        body = JSON.generate(flags)
        peer.write("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
        peer.close
      end
    end
    Timeout.timeout(15) do
      version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(version)
      fetch = lambda do |path, status, host: 'app.example.test', auth: false, forwarding: false, expected: nil|
        http = Net::HTTP.new(host, Proxy.https_port, nil)
        http.ipaddr = '127.0.0.1'
        http.use_ssl = true
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
        request = Net::HTTP::Get.new(path)
        # Client-supplied values must not choose a different ACL or management scope.
        request['X-Gate-Location'] = LocationPolicy.selector(public_host, 0)
        request['X-Gate-Scope'] = 'admin'
        request['X-Gate-Check'] = '1'
        request['X-Real-IP'] = '192.0.2.1'
        request.basic_auth('sample', credentials) if auth
        response = http.request(request)
        assert_equal status.to_s, response.code, path
        assert_equal(expected || (forwarding ? %w[credentials alias] : []), JSON.parse(response.body)) if status == 200
      end
      fetch.call('/', 200)
      fetch.call('/Sub1/sub2', 200, host: 'path.test', expected: ['/inside/app'])
      fetch.call('/Sub1/sub2/a/b?x=1&y=two', 200, host: 'path.test', expected: ['/inside/app/a/b?x=1&y=two'])
      fetch.call('/alt/', 200, host: 'path.test', expected: ['/inside/app/'])
      fetch.call('/prefix/file', 200, host: 'strip.test', expected: ['/file'])
      fetch.call('/file', 200, host: 'root.test', expected: ['/inside/app/file'])
      fetch.call('/Sub1/sub20', 404, host: 'path.test')
      fetch.call('/', 404, host: 'path.test')
      fetch.call('/alt/hidden/file', 403, host: 'path.test')
      fetch.call('/alt/basic/file', 401, host: 'path.test')
      fetch.call('/inherit/file', 303, host: 'portal.example.test')
      fetch.call('/network/file', 200, host: 'portal.example.test')
      fetch.call('/basic/file', 401, host: 'portal.example.test')
      fetch.call('/%62asic/file?name=abc', 401)
      fetch.call('/basic/file', 200, auth: true)
      fetch.call('/basic/forward/file', 200, auth: true, forwarding: true)
      Store.save('members', member.merge('force_change'=>true))
      fetch.call('/basic/file', 403, auth: true)
      fetch.call('/hidden/file', 403)
      fetch.call('/unresolved/file', 403)
      fetch.call('/_nrg/check/2', 404)
      Store.delete('lists', network['id'])
      fetch.call('/network/file', 403)
      Store.save('hosts', public_host.merge('locations'=>routes.reverse))
      fetch.call('/inherit/file', 403)
      fetch.call('/', 403)
    end
  ensure
    upstream_thread&.kill&.join
    target&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_stream_tls_uses_private_socket_and_requires_a_certificate
    row = { 'id'=>7, 'stream_tls'=>true, 'tcp'=>true, 'incoming_port'=>25454, 'target'=>'127.0.0.1', 'port'=>8080 }
    assert_raises(Proxy::ConfigError) { Proxy.validate_streams([row]) }
    row['certificate_id'] = Certificates.issue('type'=>'self_signed','domains'=>['tcp.example.test'])['id']
    Proxy.validate_streams([row])
    config = Proxy.stream_config([row])
    socket = Proxy.stream_socket(row)
    assert_includes config, "listen unix:#{socket} ssl;"
    %w[target port certificate_id incoming_port].each do |field|
      refute_equal socket, Proxy.stream_socket(row.merge(field=>'12345'))
    end
    assert_equal socket, Proxy.stream_socket(row.merge('deny_ids'=>[23]))
    assert_includes config, 'proxy_pass 127.0.0.1:8080;'
    assert_raises(Proxy::ConfigError) { Proxy.validate_streams([row.merge('tcp'=>false, 'udp'=>true)]) }
  end

  def test_builtin_stream_does_not_load_a_second_module
    original = ENV['NGINX_STREAM_MODULE']
    ENV['NGINX_STREAM_MODULE'] = 'builtin'
    row = { 'id'=>7, 'stream_tls'=>true, 'target'=>'127.0.0.1', 'port'=>8080,
            'certificate_id'=>Certificates.issue('type'=>'self_signed','domains'=>['tcp.example.test'])['id'] }
    config = Proxy.stream_config([row])
    assert_includes config, 'stream {'
    refute_includes config, 'load_module'
  ensure
    ENV['NGINX_STREAM_MODULE'] = original
  end

  def test_live_angie_stream_tls_termination
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    stream_module = ENV.fetch('NGINX_STREAM_MODULE','builtin')
    skip 'Angie stream module required' unless stream_module == 'builtin' || File.file?(stream_module)
    target = fixture_listener
    cert = Certificates.issue('type'=>'self_signed', 'domains'=>['tcp.example.test'])
    stream = Store.save('streams', 'name'=>'TLS fixture', 'enabled'=>true, 'stream_tls'=>true, 'tcp'=>true,
                        'incoming_port'=>25454, 'target'=>'127.0.0.1', 'port'=>target.local_address.ip_port,
                        'login'=>'none', 'certificate_id'=>cert.fetch('id'))
    version = SecureRandom.hex(12)
    text = Proxy.preview(version: version).gsub(/listen (\d+)(?= |;)/, 'listen 127.0.0.1:\1')
    FileUtils.mkdir_p(Proxy.directory)
    endpoint = Proxy.stream_socket(stream)
    begin
      UNIXServer.open("#{Proxy.directory}/probe.sock", &:close)
    rescue Errno::EPERM
      # In sandboxes without AF_UNIX, expose only this test listener on loopback.
      port = fixture_port
      text = text.sub("listen unix:#{endpoint} ssl;", "listen 127.0.0.1:#{port} ssl;")
    end
    candidate = "#{Proxy.directory}/test.conf"
    File.write(candidate, text)
    Proxy.validate(candidate)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', candidate, '-g', 'daemon off;')
    Timeout.timeout(10) do
      sleep(0.01) until Proxy.serving?(version)
      transport = port ? TCPSocket.new('127.0.0.1', port) : UNIXSocket.new(endpoint)
      expected = OpenSSL::X509::Certificate.new(File.read(Certificates.paths(cert['id']).first))
      context = OpenSSL::SSL::SSLContext.new
      context.cert_store = OpenSSL::X509::Store.new.tap { |store| store.add_cert(expected) }
      context.verify_mode = OpenSSL::SSL::VERIFY_PEER
      context.verify_hostname = true
      tls = OpenSSL::SSL::SSLSocket.new(transport, context)
      tls.hostname = 'tcp.example.test'
      tls.connect
      assert_equal expected.to_der, tls.peer_cert.to_der
      sample = SecureRandom.random_bytes(4096)
      tls.write(sample)
      plain = target.accept
      assert_equal sample, plain.read(sample.bytesize)
      plain.write('ok')
      assert_equal 'ok', tls.read(2)
    ensure
      tls&.close
      transport&.close
      plain&.close
    end
  ensure
    target&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_live_tls_relay_switches_only_on_commit_and_restores_rolled_back_target
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    stream_module = ENV.fetch('NGINX_STREAM_MODULE','builtin')
    skip 'Angie stream module required' unless stream_module == 'builtin' || File.file?(stream_module)
    FileUtils.mkdir_p(Proxy.directory)
    relay = RelayProcess.new(&Gate.method(:stream_allowed?))
    begin
      UNIXServer.open("#{Proxy.directory}/probe.sock", &:close)
    rescue Errno::EPERM
      # In sandboxes without Unix listeners, give each versioned private
      # path its own loopback port on both sides of the TLS hop.
      ports = Hash.new { |map, path| map[path] = fixture_port }
      original = Proxy.method(:preview)
      preview = lambda do |version:|
        original.call(version: version).gsub(/listen unix:(\S+\/tls-\w+\.sock) ssl;/) do
          "listen 127.0.0.1:#{ports[$1]} ssl;"
        end
      end
      relay.define_singleton_method(:configuration) do |previous|
        super(previous).tap do |config|
          config&.at(3)&.each do |route|
            route.merge!('stream_tls'=>false, 'port'=>ports.fetch(route.fetch('tls_socket')))
          end
        end
      end
      return Proxy.stub(:preview, preview) { exercise_tls_switch(relay) }
    end
    exercise_tls_switch(relay)
  end

  def exercise_tls_switch(relay)
    first = fixture_listener
    second = fixture_listener
    port = fixture_port
    cert = Certificates.issue('type'=>'self_signed', 'domains'=>['tcp.example.test'])
    stream = Store.save('streams', 'name'=>'tls', 'tcp'=>true, 'stream_tls'=>true, 'enabled'=>true,
                        'incoming_port'=>port, 'target'=>'127.0.0.1', 'port'=>first.local_address.ip_port,
                        'login'=>'none', 'certificate_id'=>cert.fetch('id'))
    change = {'id'=>stream['id'], 'port'=>second.local_address.ip_port}
    admin = {'username'=>'test', 'admin'=>true, 'enabled'=>true}
    Proxy.apply(bootstrap: true)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;')
    version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
    thread = nil
    Timeout.timeout(10) do
      sleep(0.01) until Proxy.serving?(version)
      thread = Thread.new { relay.run }
      [first, first, second].each_with_index do |target, step|
        begin
          client = TCPSocket.new('127.0.0.1', port)
        rescue Errno::ECONNREFUSED
          sleep 0.01
          retry
        end
        tls = OpenSSL::SSL::SSLSocket.new(client)
        tls.sync_close = true
        tls.connect
        tls.write('ok')
        app = target.accept
        assert_equal 'ok', app.read(2)
        break if step == 2

        Store.db.transaction(rollback: step.zero? ? :always : :reraise) do
          candidate = Management.save('streams', change.dup, admin)
          refute_equal Proxy.stream_socket(stream), Proxy.stream_socket(candidate)
          assert_nil app.read(1)
          assert_raises(Errno::ECONNREFUSED) { TCPSocket.open('127.0.0.1', port, &:close) }
        end
      ensure
        app&.close
        tls&.close
        client&.close
      end
    end
  ensure
    relay&.stop
    thread&.join(2)
    first&.close
    second&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_idle_relay_reads_streams_only_after_committed_changes
    relay = Relay.new
    reads = 0
    original = Store.method(:all)
    counter = lambda do |kind|
      reads += 1 if kind == 'streams'
      original.call(kind)
    end
    Store.stub(:all, counter) do
      10.times { relay.send(:review) }
      assert_equal 1, reads
      Store.save('audit', 'action'=>'unrelated')
      Store.db.transaction(rollback: :always) { Store.save('streams', 'enabled'=>false) }
      relay.send(:review)
      assert_equal 1, reads

      row = Store.db.transaction do
        saved = Store.save('streams', 'enabled'=>false)
        relay.send(:review)
        assert_equal 1, reads
        saved
      end
      3.times { relay.send(:review) }
      assert_equal 2, reads
      Store.save('streams', row.merge('name'=>'Edited'))
      relay.send(:review)
      assert_equal 3, reads
      Store.db.transaction(rollback: :always) { Store.delete('streams', row['id']) }
      relay.send(:review)
      assert_equal 3, reads
      Store.delete('streams', row['id'])
      relay.send(:review)
      assert_equal 4, reads
    end
  ensure
    relay&.close
  end

  def test_idle_relay_waits_for_a_commit_and_wakes_on_stop
    relay = Relay.new
    entered = Queue.new
    thread = nil
    wait = Store.method(:wait_for_streams)
    observe = lambda do |revision|
      entered << revision
      wait.call(revision)
    end
    Store.stub(:wait_for_streams, observe) do
      # Drain the notification from the initial settings creation.
      Store.wake_relay
      thread = Thread.new { relay.run }
      Timeout.timeout(4) do
        2.times { assert_same Store.stream_revision, entered.pop }
        Store.db.transaction(rollback: :always) { Store.save('streams', 'enabled'=>false) }
        assert_nil entered.pop(timeout: 0.6)
        Store.save('streams', 'enabled'=>false)
        assert_same Store.stream_revision, entered.pop
        relay.stop
        assert thread.join(1)
      end
    end
  ensure
    relay&.stop
    thread&.join(2)
  end

  def test_relay_retries_unavailable_ports_and_closes_deleted_listener
    blocker = fixture_listener
    port = blocker.local_address.ip_port
    relay = Relay.new
    relay.send(:review)
    row = Store.save('streams', 'tcp'=>true, 'port'=>8080, 'target'=>'127.0.0.1', 'incoming_port'=>port)
    assert_match(/unavailable/, capture_io { relay.send(:review) }.last)
    blocker.close
    relay.send(:review)
    assert_raises(Errno::EADDRINUSE) { TCPServer.open('127.0.0.1', port) {} }
    Store.delete('streams', row['id'])
    relay.send(:review)
    TCPServer.open('127.0.0.1', port) { |s| assert_equal port, s.local_address.ip_port }
  ensure
    blocker&.close
    relay&.close
  end

  def test_stream_check_interval_accepts_fractional_seconds_with_either_separator
    assert_equal 3, Access.stream_check_interval({})
    {'0,1'=>0.1, '0.75'=>0.75, '3'=>3.0, '60,0'=>60.0}.each do |raw, seconds|
      settings = Access.validate_settings!('stream_check_interval'=>raw)
      assert_equal seconds, settings['stream_check_interval']
    end
    ['', '0', '-1', '0.01', '60,1', '0,5.1', '1e1', 'NaN', 'Infinity'].each do |raw|
      assert_raises(ArgumentError) { Access.validate_settings!('stream_check_interval'=>raw) }
    end
  end

  def test_relay_uses_committed_interval_and_rechecks_once_per_ip
    stamp = 100.0
    checks = []
    relay = Relay.new { |id, ip| checks << [id, ip]; true }
    relay.stub(:now, -> { stamp }) do
      relay.send(:review)
      flows = relay.instance_variable_get(:@flows)
      2.times do |index|
        listener = Relay::Listener.new(nil, {'id'=>42}, index.zero? ? 'tcp' : 'udp')
        flows[index] = Relay::Flow.new(listener, nil, Addrinfo.tcp('127.0.0.1', 42), index, 200)
      end
      stamp = 102.99
      relay.send(:review)
      assert_empty checks
      stamp = 103.0
      relay.send(:review)
      assert_equal [[42, '127.0.0.1']], checks

      Store.save('settings', Store.settings.merge('stream_check_interval'=>0.25))
      relay.send(:review)
      assert_equal 2, checks.size
      stamp = 103.24
      relay.send(:review)
      assert_equal 2, checks.size
      stamp = 103.25
      relay.send(:review)
      assert_equal 3, checks.size
    end
  end

  def test_relay_child_follows_committed_listeners_and_recovers
    port = fixture_port
    row = Store.save('streams', 'enabled'=>false, 'port'=>80, 'target'=>'127.0.0.1',
                                'incoming_port'=>port, 'tcp'=>true, 'login'=>'none', 'secret'=>'not-for-relay')
    supervisor = RelayProcess.new { false }
    thread = Thread.new { supervisor.run }
    Timeout.timeout(8) do
      sleep 0.1
      assert_nil supervisor.stats.pid
      row = Store.save('streams', row.merge('enabled'=>true))
      sleep 0.01 until (pid = supervisor.stats.pid)
      refute_equal Process.pid, pid
      refute_includes supervisor.send(:configuration).last.first.keys, 'secret'
      Process.kill('KILL', pid)
      sleep 0.01 until supervisor.stats.pid && supervisor.stats.pid != pid
      Store.save('streams', row.merge('enabled'=>false))
      sleep 0.01 while supervisor.stats.pid
      Store.save('streams', row)
      sleep 0.01 until supervisor.stats.pid
      Store.delete('streams', row['id'])
      sleep 0.01 while supervisor.stats.pid
      assert thread.alive?
    end
  ensure
    supervisor&.stop
    assert thread&.join(3)
  end

  def test_stream_revocation_disconnects_tcp_and_udp
    target = fixture_listener
    port = target.local_address.ip_port
    datagrams = UDPSocket.new
    datagrams.bind('127.0.0.1', port)
    listen = fixture_port
    row = Store.save('streams', 'name'=>'Both', 'enabled'=>true, 'port'=>port, 'incoming_port'=>listen, 'tcp'=>true, 'udp'=>true,
                                'target'=>'127.0.0.1', 'login'=>'gui', 'auth_domain'=>'stream.example.test')
    permitted = true
    relay = RelayProcess.new { |id, ip| id == row['id'] && ip == '127.0.0.1' && permitted }
    thread = Thread.new { relay.run }
    Timeout.timeout(9) do
      begin
        client = TCPSocket.new('127.0.0.1', listen)
      rescue Errno::ECONNREFUSED
        sleep 0.02
        retry
      end
      client.write('tcp')
      app = target.accept
      assert_equal 'tcp', app.read(3)
      app.write('ok')
      assert_equal 'ok', client.read(2)
      udp = UDPSocket.new
      udp.connect('127.0.0.1', listen)
      udp.send('udp', 0)
      data, address = datagrams.recvfrom(1024)
      assert_equal 'udp', data
      datagrams.send('ok', 0, address[3], address[1])
      assert_equal 'ok', udp.recv(1024)
      # A reader can wake before the relay accounts for its successful write.
      # Use the enclosing timeout and still check the exact totals below.
      loop do
        totals = relay.stats.sample
        break if totals.values.all? { |row| row[:downstream_bytes_total] >= 2 }
        sleep 0.005
      end
      %w[tcp udp].each do |protocol|
        values = relay.stats.sample.fetch(protocol)
        assert_equal [1,1,3,2], values.values_at(:active,:opened_total,:upstream_bytes_total,:downstream_bytes_total)
      end
      permitted = false
      assert_nil client.read(1)
      udp.send('not allowed', 0)
      assert_nil IO.select([datagrams], [], [], 0.3)
    ensure
      [client, app, udp].compact.each(&:close)
    end
  ensure
    relay&.stop
    thread&.join
    target&.close
    datagrams&.close
  end
end
