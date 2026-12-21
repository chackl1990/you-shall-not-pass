# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require 'puma'
require_relative '../lib/proxy'
require_relative '../nginx/relay'
require 'net/http'
require 'timeout'

class ProxyTest < GateTest
  PORTS = %w[NRG_PUMA_PORT NRG_STATUS_PORT NRG_HTTP_PORT NRG_HTTPS_PORT NRG_ADMIN_PORT].freeze

  def setup
    @old_env = ENV.to_h.slice(*PORTS, 'NRG_IPV6')
    super
    Gate.setup
    sockets = PORTS.map { TCPServer.new('127.0.0.1', 0) }
    PORTS.zip(sockets).each { |key, socket| ENV[key] = socket.local_address.ip_port.to_s }
    sockets.each(&:close)
    ENV['NRG_IPV6'] = '0'
  end

  def teardown
    (PORTS + ['NRG_IPV6']).each { |key| ENV[key] = @old_env[key] }
    super
  end

  def private_response(response)
    %w[Server X-Powered-By X-AspNet-Version Via].each { |header| assert_nil response[header] }
    refute_match(/nginx|puma|ruby|tabler/i, response.body.to_s)
    response
  end

  def proxy_record
    { 'domains' => ['app.example.test'], 'type' => 'proxy', 'target' => '127.0.0.1', 'port' => 9999,
      'enabled' => true, 'login' => 'basic', 'http2' => true, 'websockets' => true, 'block_exploits' => true }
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

  def test_domains_and_ports_must_be_unambiguous
    Store.save('hosts', proxy_record)
    Store.save('hosts', proxy_record.merge('domains'=>['APP.example.test']))
    assert_raises(ArgumentError) { Proxy.preview }
    row = { 'tcp'=>true, 'port'=>1234, 'target'=>'localhost', 'incoming_port'=>Proxy.admin_port }
    assert_raises(ArgumentError) { Proxy.validate_streams([row]) }
    row['incoming_port'] = 25000
    assert_raises(ArgumentError) { Proxy.validate_streams([row, row]) }
    Proxy.validate_streams([row, row.merge('tcp'=>false, 'udp'=>true)])
  end

  def test_real_nginx_reloads_and_authorizes_before_redirecting
    skip 'nginx required' unless system('nginx', '-v', out: File::NULL, err: File::NULL)
    Store.save('hosts', proxy_record.merge('cache'=>true, 'locations'=>[{'path'=>'/media', 'target'=>'127.0.0.1/files', 'port'=>8888}]))
    Store.save('hosts', proxy_record.merge('domains'=>['dead.example.test'], 'type'=>'dead', 'login'=>'gui'))
    redirect = Store.save('hosts', proxy_record.merge('domains'=>['redirect.example.test'], 'type'=>'redirect',
                                                      'login'=>'none', 'redirect_url'=>'https://target.test/'))
    Store.save('streams', {'tcp'=>true, 'incoming_port'=>27777, 'port'=>2222, 'target'=>'127.0.0.1',
                           'login'=>'gui', 'auth_domain'=>'stream.example.test'})
    Proxy.apply(bootstrap: true)
    server = TCPServer.new('127.0.0.1', ENV['NRG_PUMA_PORT'].to_i)
    pid = spawn('nginx', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;')
    Timeout.timeout(10) do
      version = File.read("#{Proxy.directory}/nginx.conf")[/return 200 "([a-f0-9]{24})"/, 1]
      sleep(0.01) until Proxy.serving?(version)
      Proxy.apply
      plain = Net::HTTP.new('127.0.0.1', Proxy.http_port, nil)
      assert_equal '404', private_response(plain.get('/_gate/auth.js', 'Host'=>'redirect.example.test')).code
      [403, 200].each do |status|
        answer = Thread.new do
          client = server.accept
          headers = +''
          headers << client.readpartial(4096) until headers.include?("\r\n\r\n")
          client.write("HTTP/1.1 #{status} Example\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
          client.close
          headers
        end
        http = Net::HTTP.new('127.0.0.1', Proxy.http_port, nil)
        response = private_response(http.get('/original', 'Host'=>'redirect.example.test'))
        assert_includes answer.value, "X-Gate-Scope: hosts:#{redirect['id']}"
        assert_equal(status == 403 ? '403' : '301', response.code)
      end
      entry = File.foreach("#{Proxy.directory}/access.log").map { |line| JSON.parse(line) }.find { |r| r['host'] == 'redirect.example.test' }
      assert_equal "hosts:#{redirect['id']}", entry.fetch('scope')
      file = "#{Proxy.directory}/nginx.conf"
      before = File.read(file)
      Store.save('hosts', redirect.merge('advanced'=>'invalid_nginx_directive;'))
      assert_raises(Proxy::ConfigError) { Proxy.apply }
      assert_equal before, File.read(file)
    end
  ensure
    server&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def test_nginx_puma_basic_and_gui_boundaries
    skip 'nginx required' unless system('nginx', '-v', out: File::NULL, err: File::NULL)
    puma = Puma::Server.new(App.new, nil, min_threads: 1, max_threads: 2)
    puma.add_tcp_listener('127.0.0.1', Integer(ENV['NRG_PUMA_PORT']))
    puma.run
    target = TCPServer.new('127.0.0.1', 0)
    password = SecureRandom.hex(16)
    list = Store.save('user_lists', 'name'=>'Visitors', 'type'=>'local', 'enabled'=>true)
    Store.save('members', 'list_id'=>list['id'], 'enabled'=>true, 'username'=>'sample', 'password_hash'=>Identity.password_hash(password))
    %w[basic gui].each do |login|
      Store.save('hosts', proxy_record.merge('domains'=>["#{login}.example.test"], 'login'=>login,
                                             'port'=>target.local_address.ip_port, 'user_list_ids'=>[list['id']]))
    end
    Store.save('hosts', proxy_record.merge('domains'=>['force.example.test'], 'type'=>'dead', 'login'=>'none', 'force_ssl'=>true))
    Proxy.apply(bootstrap: true)
    pid = spawn('nginx', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', 'nginx.conf', '-g', 'daemon off;')
    Timeout.timeout(10) do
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
        response = private_response(http.request(req))
        assert_equal %w[303 401 200][i], response.code
        assert_match(%r{/_gate/login$}, response['Location']) if i.zero?
        assert_match(/Basic realm="Restricted"/, response['WWW-Authenticate']) if i == 1
      end
      refute_match(/Authorization|__Host-s_/, app.value)
      assert_includes app.value, 'Cookie: safe=yes'

      wrong_scheme = Net::HTTP.new('127.0.0.1', Proxy.admin_port, nil)
      assert_equal '400', private_response(wrong_scheme.get('/')).code
      http = Net::HTTP.new('127.0.0.1', Proxy.http_port, nil)
      assert_equal '404', private_response(http.get('/')).code
      challenge = '/.well-known/acme-challenge/test-token'
      File.write("#{Store.data}/acme#{challenge}", 'test-response')
      assert_equal 'test-response', http.get(challenge).body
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
      assert_equal '403', http.get(challenge).code
      assert_equal '403', http.get('/', 'Host'=>'gui.example.test').code
    end
  ensure
    target&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
    puma&.stop(true)
  end

  def test_stream_tls_uses_private_socket_and_requires_a_certificate
    row = { 'id'=>7, 'stream_tls'=>true, 'tcp'=>true, 'incoming_port'=>25454, 'target'=>'127.0.0.1', 'port'=>8080 }
    assert_raises(Proxy::ConfigError) { Proxy.validate_streams([row]) }
    row['certificate_id'] = Certificates.issue('type'=>'self_signed','domains'=>['tcp.example.test'])['id']
    Proxy.validate_streams([row])
    config = Proxy.stream_config([row])
    assert_includes config, "listen unix:#{Proxy.stream_socket(row)} ssl;"
    assert_includes config, 'proxy_pass 127.0.0.1:8080;'
    assert_raises(Proxy::ConfigError) { Proxy.validate_streams([row.merge('tcp'=>false, 'udp'=>true)]) }
    if system('nginx', '-v', out: File::NULL, err: File::NULL) &&
       File.file?(ENV.fetch('NGINX_STREAM_MODULE','/usr/lib/nginx/modules/ngx_stream_module.so'))
      Store.save('streams', row.reject { |key, _| key == 'id' })
      FileUtils.mkdir_p(Proxy.directory)
      candidate = "#{Proxy.directory}/test.conf"
      # Some CI sandboxes disallow AF_UNIX. Validate the same TLS server on
      # loopback there. Production always binds in the private data directory.
      begin
        UNIXServer.open("#{Proxy.directory}/probe.sock", &:close)
        text = Proxy.preview
      rescue Errno::EPERM
        port = TCPServer.open('127.0.0.1', 0) { |s| s.local_address.ip_port }
        text = Proxy.preview.sub(%r{listen unix:[^ ]+/tls-[0-9]+\.sock ssl;}, "listen 127.0.0.1:#{port} ssl;")
      end
      File.write(candidate, text)
      Proxy.validate(candidate)
    end
  end

  def test_stream_revocation_disconnects_tcp_and_udp
    target = TCPServer.new('127.0.0.1', 0)
    port = target.local_address.ip_port
    datagrams = UDPSocket.new
    datagrams.bind('127.0.0.1', port)
    listen = TCPServer.open('127.0.0.1', 0) { |s| s.local_address.ip_port }
    row = Store.save('streams', 'name'=>'Both', 'enabled'=>true, 'port'=>port, 'incoming_port'=>listen, 'tcp'=>true, 'udp'=>true,
                                'target'=>'127.0.0.1', 'login'=>'gui', 'auth_domain'=>'stream.example.test')
    permitted = true
    relay = Relay.new { |id, ip| id == row['id'] && ip == '127.0.0.1' && permitted }
    relay.tick
    thread = Thread.new { relay.run }
    Timeout.timeout(6) do
      client = TCPSocket.new('127.0.0.1', listen)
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
