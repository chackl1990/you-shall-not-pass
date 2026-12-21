# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/directory'
require_relative '../lib/identity'
require_relative '../lib/certificates'

class DirectoryTest < GateTest
  LIST = { 'type' => 'ldap', 'ldap_host' => '127.0.0.1',
           'ldap_dn' => 'uid={username},ou=People,dc=example,dc=org' }.freeze

  def test_settings_and_credential_validation
    assert_equal LIST, Directory.validate!(LIST)
    assert Directory.validate!(LIST.merge('ldap_host' => 'ldap.example.org'))
    [
      { 'ldap_host' => 'ldap://localhost' }, { 'ldap_port' => 65536 },
      { 'ldap_dn' => 'cn=admin' }, { 'ldap_dn' => 'cn={username},invalid' },
      { 'ldap_dn' => 'cn={username},dc={username}' }
    ].each do |change|
      assert_raises(ArgumentError) { Directory.validate!(LIST.merge(change)) }
    end
    refute Directory.valid?(LIST, 'name', '')
    refute Directory.valid?(LIST, 'alice,dc=invalid', 'example')
    refute Directory.valid?(LIST.merge('enabled' => false), 'alice', 'example')
  end

  def test_identity_filters_before_bind
    list = Store.save('user_lists', LIST.merge('enabled' => true))
    member = Store.save('members', 'username' => 'alice', 'list_id' => list['id'], 'enabled' => true)
    resource = { 'enabled' => true, 'user_list_ids' => [list['id']] }
    calls = []
    Directory.stub(:valid?, ->(source, username, _) { calls << [source['id'], username] }) do
      refute Identity.password_user('hosts:5', resource, 'unlisted', 'example')
      refute Identity.password_user('hosts:6', resource.merge('user_list_ids' => []), 'alice', 'example')
      refute Identity.password_user('admin', {}, 'alice', 'example')
      assert_empty calls
      assert_equal member, Identity.password_user('hosts:5', resource, 'alice', 'example')
      assert_equal [[list['id'], 'alice']], calls
    end
  end

  # Actual TLS handshake and LDAPv3 bind with an ephemeral loopback responder.
  def local_bind(san:, trust:, password:)
    context = OpenSSL::SSL::SSLContext.new
    context.cert, context.key = Certificates.send(:generate, [san])
    tcp = TCPServer.new('127.0.0.1', 0)
    server = OpenSSL::SSL::SSLServer.new(tcp, context)
    thread = Thread.new do
      conn = server.accept
      id, bind = conn.read_ber(Net::LDAP::AsnSyntax)
      ok = bind[1] == 'uid=alice,ou=People,dc=example,dc=org' && bind[2] == 'test-only'
      reply = [(ok ? 0 : 49).to_ber_enumerated, ''.to_ber, ''.to_ber].to_ber_appsequence(1)
      conn.write([id.to_ber, reply].to_ber_sequence)
    rescue OpenSSL::SSL::SSLError, EOFError, Errno::ECONNRESET
      # Expected for rejected certificates.
    ensure
      conn&.close
    end
    roots = Directory.trust
    roots.add_cert(context.cert) if trust
    Directory.stub(:trust, roots) do
      Directory.valid?(LIST.merge('ldap_port' => tcp.addr[1]), 'alice', password)
    end
  ensure
    tcp&.close
    thread&.kill unless thread&.join(1)
  end

  def test_ldaps_success_credentials_chain_and_name
    assert local_bind(san: '127.0.0.1', trust: true, password: 'test-only')
    refute local_bind(san: '127.0.0.1', trust: true, password: 'incorrect')
    refute local_bind(san: '127.0.0.1', trust: false, password: 'test-only')
    refute local_bind(san: 'other.example.org', trust: true, password: 'test-only')
  end
end
