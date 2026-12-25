# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative '../lib/access_listener'
require_relative '../lib/nginx_status'
require 'net/http'
require 'timeout'

class NginxStatusTest < GateTest
  PORTS = %w[NRG_PUMA_PORT NRG_PUBLIC_PORT NRG_CHECK_PORT NRG_STATUS_PORT NRG_HTTP_PORT NRG_HTTPS_PORT NRG_ADMIN_PORT NRG_METRICS_PORT].freeze
  STUB = "Active connections: 5 \nserver accepts handled requests\n 98 97 120 \nReading: 1 Writing: 1 Waiting: 3 \n"

  def setup
    @old_env = ENV.to_h.slice(*PORTS, 'NRG_IPV6')
    super
    sockets = PORTS.map { TCPServer.new('127.0.0.1', 0) }
    PORTS.zip(sockets).each { |key, socket| ENV[key] = socket.local_address.ip_port.to_s }
    sockets.each(&:close)
    if ENV['YSNP_CONTAINER']
      ENV.delete('NRG_PUBLIC_PORT')
      ENV.delete('NRG_CHECK_PORT')
    end
    ENV['NRG_IPV6'] = '0'
  end

  def teardown
    @checks&.stop
    (PORTS + ['NRG_IPV6']).each { |key| ENV[key] = @old_env[key] }
    super
  end

  def sample(*fragments, stall: false, limit: nil)
    server = TCPServer.new('127.0.0.1', Integer(ENV.fetch('NRG_STATUS_PORT')))
    responder = Thread.new do
      client = server.accept
      request = client.gets
      client.gets("\r\n\r\n")
      fragments.each { |data| client.write(data) }
      sleep 5 if stall
      request
    ensure
      client&.close
    end
    reading = Timeout.timeout(2) do
      limit ? NginxStatus.response(NginxStatus::REQUEST, limit: limit) : NginxStatus.read
    end
    assert_equal "GET /stub_status HTTP/1.0\r\n", responder.value unless stall
    reading
  ensure
    responder&.kill&.join
    server&.close
  end

  def test_valid_and_invalid_status
    ok = "HTTP/1.1 200 OK\r\nContent-Length: #{STUB.bytesize}\r\n\r\n"
    assert_equal({active:5, accepted:98, handled:97, requests:120, reading:1, writing:1, waiting:3},
                 sample(ok, STUB[0, 20], STUB[20..]))
    assert_nil sample(ok.sub('200', '503'), STUB)
    assert_nil sample(ok, STUB.sub('98', '-1'))
    assert_nil sample(ok, STUB.chop)
    assert_nil sample("HTTP/1.0 200 OK\r\n\r\n", "unexpected body\n")
    assert_nil sample("HTTP/1.0 200 OK\r\n\r\n", STUB, ' ' * NginxStatus::LIMIT)
  end

  def test_large_status_response_preserves_every_chunk
    body = 'a' * 16_384 + 'b' * 16_384 + 'tail'
    header = "HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\n\r\n"
    assert_equal body, sample(header, body, limit: AngieMetrics::LIMIT)
  end

  def test_unavailable_and_stalled_status
    assert_nil sample("HTTP/1.1 200 OK\r\n", stall: true)
    assert_nil NginxStatus.read
    ENV['NRG_STATUS_PORT'] = 'not-a-port'
    assert_nil NginxStatus.read
    ENV.delete('NRG_STATUS_PORT')
    assert_equal "#{Proxy.runtime}/status.sock", Proxy.status_address.unix_path
    assert_nil NginxStatus.read
  end

  def test_real_private_listener_and_public_duration
    skip 'Angie required' unless system('angie', '-v', out: File::NULL, err: File::NULL)
    @checks = AccessListener.new
    public_worker = PortalProcess.new(public_socket: File.join(Store.data, 'run', 'public.sock'))
    management = TCPServer.new('127.0.0.1', Integer(ENV.fetch('NRG_PUMA_PORT')))
    # Exercise a visible public response, even with silent drops as the default.
    Store.save('settings', Store.settings.merge('default_site'=>'404'))
    version = SecureRandom.hex(12)
    text = Proxy.preview(version: version).gsub(/listen (\d+)(?= |;)/, 'listen 127.0.0.1:\1')
    assert_equal 1, text.scan('location = /stub_status').size
    FileUtils.mkdir_p("#{Proxy.directory}/empty")
    conf = "#{Proxy.directory}/test.conf"
    File.write(conf, text)
    Proxy.validate(conf)
    pid = spawn('angie', '-e', 'stderr', '-p', "#{Proxy.directory}/", '-c', conf, '-g', 'daemon off;')
    Timeout.timeout(8) do
      sleep(0.01) until Proxy.serving?(version)
      first = NginxStatus.read
      assert_equal NginxStatus::FIELDS, first.keys
      assert first.values.all? { |n| n.is_a?(Integer) && n >= 0 }
      assert_operator first[:active], :>=, 1
      assert_operator first[:requests], :>=, 1

      response = Net::HTTP.new('127.0.0.1', Proxy.http_port, nil).get('/stub_status')
      assert_equal '404', response.code
      refute_includes response.body, 'Active connections'
      assert_nil IO.select([management], [], [], 0)
      assert_operator NginxStatus.read[:requests], :>, first[:requests]
      assert Proxy.serving?(version)

      # Angie may finish logging just after the client receives the response.
      path = "#{Proxy.directory}/access.log"
      sleep(0.01) until File.size?(path)
      entries = File.readlines(path)
      assert_equal 1, entries.size
      duration = JSON.parse(entries.first).fetch('duration')
      assert_kind_of Numeric, duration
      assert_operator duration, :>=, 0

      native = AngieMetrics.read
      assert native, 'Native status API did not return valid counters'
      assert_equal 1, native[:protocols]['http']
      assert_equal 1, native[:traffic]["default"][:client_errors]
      assert_equal 1, native[:histograms]["request"][:buckets].last
      assert_operator native[:pages][:used], :>, 0
      assert_equal 1, native[:servers]['default_http'][:responses]['404']
      assert_equal 0, native[:protocols]['http3']
      public_api = Net::HTTP.new('127.0.0.1', Proxy.http_port, nil).get('/native_http_status')
      assert_equal '404', public_api.code
      refute_includes public_api.body, 'metric_zones'
    end
  ensure
    public_worker&.stop
    management&.close
    if pid
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end
end
