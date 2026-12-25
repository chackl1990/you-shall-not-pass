# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require_relative '../lib/relay_process'
require 'timeout'

class StreamControlTest < GateTest
  ADMIN = {'username'=>'operator', 'admin'=>true, 'enabled'=>true}.freeze

  def setup
    super
    Gate.setup
    @ipv6 = ENV['NRG_IPV6']
    ENV['NRG_IPV6'] = '0'
    Store.save('settings', Store.settings.merge('stream_check_interval'=>60))
    @target = TCPServer.new('127.0.0.1', 0)
    @sockets = [@target]
    @port = available_port
    @stream = {'name'=>'test', 'enabled'=>true, 'tcp'=>true, 'incoming_port'=>@port,
               'target'=>'127.0.0.1', 'port'=>@target.local_address.ip_port, 'login'=>'none'}
  end

  def teardown
    @relay&.stop
    @thread&.join(3)
    @sockets.each(&:close)
    ENV['NRG_IPV6'] = @ipv6
    super
  end

  def available_port
    TCPServer.open('127.0.0.1', 0) { |s| s.local_address.ip_port }
  end

  def start(&decision)
    @relay = RelayProcess.new(&(decision || Gate.method(:stream_allowed?)))
    @thread = Thread.new { @relay.run }
  end

  def connect(ip = '127.0.0.1', port = @port)
    client = TCPSocket.new('127.0.0.1', port, ip, 0)
    @sockets << client
    client
  rescue Errno::ECONNREFUSED
    sleep 0.01
    retry
  end

  def open_flow(ip = '127.0.0.1', port = @port, target = @target)
    client = connect(ip, port)
    client.write('tcp')
    app = target.accept
    @sockets << app
    assert_equal 'tcp', app.read(3)
    [client, app]
  end

  def datagram(ip, server)
    client = UDPSocket.new
    @sockets << client
    client.bind(ip, 0)
    client.connect('127.0.0.1', @port)
    client.send('udp', 0)
    data, peer = server.recvfrom(1024)
    assert_equal 'udp', data
    [client, peer]
  end

  def test_interleaved_tcp_and_udp_preserve_pending_bytes_and_datagram_boundaries
    server = UDPSocket.new
    @sockets << server
    server.bind('127.0.0.1', @stream['port'])
    Store.save('streams', @stream.merge('udp'=>true))
    start
    Timeout.timeout(8) do
      first, first_app = open_flow
      second, second_app = open_flow('127.0.0.2')
      udp, peer = datagram('127.0.0.1', server)
      payload = ("\x00\xffBYTES".b * 12_000)
      first.write(payload)
      second.write('short')
      first_app.write('reverse')
      ["\x00\xfe".b * 15_000, 'small', ''].each do |packet|
        udp.send(packet, 0)
        data, address = server.recvfrom(65_535)
        assert_equal [packet, peer], [data, address]
        server.send(packet, 0, peer[3], peer[1])
        assert_equal packet, udp.recv(65_535)
      end
      assert_equal 'short', second_app.read(5)
      assert_equal payload, first_app.read(payload.bytesize)
      assert_equal 'reverse', first.read(7)
      first.close_write
      assert_nil first_app.read(1)
      first_app.write('after EOF')
      assert_equal 'after EOF', first.read(9)
    end
  end

  def test_committed_list_change_rechecks_each_peer_and_preserves_eligible_tcp_and_udp
    server = UDPSocket.new
    @sockets << server
    server.bind('127.0.0.1', @stream['port'])
    list = Store.save('lists', 'type'=>'ip', 'name'=>'deny', 'entries'=>[])
    Store.save('streams', @stream.merge('udp'=>true, 'deny_ids'=>[list['id']]))
    start
    Timeout.timeout(6) do
      denied, upstream = open_flow
      allowed, other = open_flow('127.0.0.2')
      udp, _ = datagram('127.0.0.1', server)
      retained, peer = datagram('127.0.0.2', server)
      revision = Store.stream_revision
      change = list.merge('entries'=>['127.0.0.1'])
      Store.db.transaction(rollback: :always) { Management.save('lists', change.dup, ADMIN) }
      assert_same revision, Store.stream_revision
      upstream.write('ok')
      assert_equal 'ok', denied.read(2)
      Management.save('lists', change, ADMIN)
      assert_nil denied.read(1)
      assert_nil upstream.read(1)
      other.write('ok')
      assert_equal 'ok', allowed.read(2)
      retained.send('still open', 0)
      data, address = server.recvfrom(1024)
      assert_equal ['still open', peer], [data, address]
      udp.send('blocked', 0)
      assert_nil IO.select([server], [], [], 0.15)
      Store.save('locks', 'type'=>'hard', 'scope'=>'global', 'rule'=>'127.0.0.2')
      assert_nil allowed.read(1)
    end
  end

  def test_stream_network_edits_preserve_live_grants_and_stopping_the_tab_wakes_the_relay
    list = Store.save('user_lists', 'name'=>'visitors', 'type'=>'local', 'enabled'=>true)
    member = Store.save('members', 'list_id'=>list['id'], 'enabled'=>true, 'username'=>'sample')
    deny = Store.save('lists', 'type'=>'ip', 'name'=>'deny', 'entries'=>['127.0.0.2'])
    row = Store.save('streams', @stream.merge('login'=>'gui', 'user_list_ids'=>[list['id']],
                                              'auth_domain'=>'test.example'))
    ip = '127.0.0.1'
    session = Identity.digest(Identity.issue("streams:#{row['id']}", row, member))
    token = SecureRandom.hex(32)
    Gate.touch(row, ip, token, 'start', session:session)
    start
    Timeout.timeout(6) do
      client, upstream = open_flow
      Proxy.stub(:apply, true) do
        change = {'id'=>row['id'], 'deny_ids'=>[deny['id']], 'udp'=>false, 'stream_tls'=>false}
        Management.save('streams', change, ADMIN)
      end
      assert Gate.stream_allowed?(row['id'], ip)
      upstream.write('ok')
      assert_equal 'ok', client.read(2)
      Gate.touch(row, ip, token, 'stop', session:session)
      assert_nil client.read(1)
    end
  end

  def test_route_change_waits_for_close_and_resumes_after_rollback_or_commit
    other_port = available_port
    row = Store.save('streams', @stream)
    Store.save('streams', @stream.merge('incoming_port'=>other_port))
    candidate = TCPServer.new('127.0.0.1', 0)
    @sockets << candidate
    start
    Timeout.timeout(8) do
      unaffected, backend = open_flow('127.0.0.1', other_port)
      [false, true].each do |success|
        client, app = open_flow
        apply = lambda do
          assert_nil client.read(1)
          assert_nil app.read(1)
          assert_raises(Errno::ECONNREFUSED) { TCPSocket.open('127.0.0.1', @port, &:close) }
          backend.write('ok')
          assert_equal 'ok', unaffected.read(2)
          raise Proxy::ConfigError, 'rejected' unless success
          true
        end
        save = -> { Management.save('streams', {'id'=>row['id'], 'port'=>candidate.local_address.ip_port}, ADMIN) }
        Proxy.stub(:apply, apply) do
          success ? save.call : assert_raises(Proxy::ConfigError, Sequel::DatabaseError, &save)
        end
      end
      open_flow('127.0.0.1', @port, candidate)
      assert_nil IO.select([@target], [], [], 0.1)
    end
  end

  def test_in_flight_grant_is_discarded_and_cannot_reach_the_backend
    Store.save('streams', @stream)
    entered, finish = Queue.new, Queue.new
    start do
      entered << true
      finish.pop
    end
    Timeout.timeout(6) do
      client = connect
      entered.pop
      Store.save('locks', 'type'=>'hard', 'scope'=>'global', 'rule'=>'127.0.0.1')
      finish << true
      assert_nil client.read(1)
      assert_nil IO.select([@target], [], [], 0.15)
    end
  ensure
    finish&.close
  end

  def test_pause_ignores_old_acknowledgement_and_tracks_outer_rollback
    row = Store.save('streams', @stream)
    reader, writer = IO.pipe
    @sockets.push(reader, writer)
    control = Store.stream_control
    control.notification = writer
    previous = control.revision
    update = nil
    Timeout.timeout(4) do
      update = Thread.new do
        Store.db.transaction(rollback: :always) { Store.delete('streams', row['id']) }
      end
      reader.read(1)
      current, paused = control.snapshot
      assert_equal [row['id']], paused
      control.applied(previous)
      refute update.join(0.1)
      control.applied(current)
      update.value
      assert_empty control.snapshot.last
      assert_equal row, Store.get('streams', row['id'])
    end
  ensure
    control.notification = nil
    update&.join
  end
end
