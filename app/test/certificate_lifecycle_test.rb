# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/certificates'
require 'acme-client'
require 'zip'

class CertificateLifecycleTest < GateTest
  def pair(names = %w[example.org *.example.org], internal: true)
    cert, key = Certificates.send(:generate, names, internal: internal)
    [cert.to_pem, key.private_to_pem]
  end

  def imported
    chain, key = pair
    Certificates.issue('type' => 'import', 'domains' => ['example.org'], 'fullchain' => chain, 'private_key' => key)
  end

  def archive(contents)
    files = {}
    Zip::File.open_buffer(contents) do |zip|
      files = zip.entries.to_h do |entry|
        assert_equal 0o600, entry.unix_perms
        [entry.name, zip.read(entry.name)]
      end
    end
    files
  end

  def simulated_acme
    Certificates.set_requests(true)
    row = Certificates.issue('type' => 'acme', 'domains' => 'example.org', 'email' => 'cert@example.org',
                             'staging' => true, 'terms' => true)
    pem, private_key = pair
    Certificates.stub(:order, [pem, OpenSSL::PKey.read(private_key)]) { assert Certificates.tick }
    Store.get('certificates', row['id'])
  end

  def test_inspection_is_side_effect_free_and_never_returns_pem
    pem, key = pair(%w[example.org *.example.org 192.0.2.1 ::1])
    metadata = Certificates.validate_import(fullchain: pem + Certificates.ca_pem, private_key: key)
    assert_equal 'example.org', metadata['cn']
    assert_equal %w[example.org *.example.org 192.0.2.1 ::1], metadata['domains']
    assert_equal metadata['expires_at'], metadata.dig('dates', 'to')
    assert_equal OpenSSL::Digest::SHA256.hexdigest(OpenSSL::X509::Certificate.new(pem).to_der), metadata['sha256']
    refute_includes JSON.generate(metadata), '-----'
    assert Certificates.validate_key(key)
    assert_empty Store.all('certificates')
    assert_empty Certificates.validate_import(fullchain: Certificates.ca_pem, intermediate: true)['domains']
  end

  def test_rejects_malformed_and_mismatched_material
    pem, private_key = pair
    wrong_pem, wrong_key = pair
    [nil, '', pem + 'garbage', private_key + pem, pem + pem, pem + wrong_pem,
     Certificates.ca_pem, 'x' * 524_289].each do |data|
      assert_raises(ArgumentError) { Certificates.validate_import(fullchain: data) }
    end
    assert_raises(ArgumentError) { Certificates.validate_import(fullchain: pem, private_key: wrong_key) }
    assert_raises(ArgumentError) { Certificates.validate_import(fullchain: pem, intermediate: true) }
    [nil, pem, private_key + private_key, private_key + 'text'].each do |data|
      assert_raises(ArgumentError) { Certificates.validate_key(data) }
    end
  end

  def test_pem_boundaries_and_whitespace
    pem, key = pair
    chain = "\r\n" + pem.gsub("\n", "\r\n") + " \t\n" + Certificates.ca_pem + "\n"
    assert_includes Certificates.validate_import(fullchain: chain, private_key: key)['domains'], 'example.org'
    ["-----BEGIN CERTIFICATE-----" + ' ' * 520_000 + '!', pem + "\0", pem * 21].each do |bad|
      assert_raises(ArgumentError) { Certificates.validate_import(fullchain: bad) }
    end
    bad_key = "-----BEGIN PRIVATE KEY-----" + ' ' * 65_000 + '!'
    assert_raises(ArgumentError) { Certificates.validate_key(bad_key) }
  end

  def test_acme_email_requires_one_at_and_an_interior_domain_dot
    fields = {'terms'=>true}
    ['@example.org', 'a@localhost', 'a@.com', 'a@example.', 'a@@example.org',
     "a@bad host.com", 'a@' + 'a' * 50_000 + '.' + 'b' * 50_000 + '@'].each do |bad|
      assert_raises(ArgumentError) { Certificates.send(:configure_acme, {}, fields.merge('email'=>bad)) }
    end
    row = {'domains'=>['example.org']}
    Certificates.send(:configure_acme, row, fields.merge('email'=>'admin+home@sub.example.org'))
    assert_equal 'admin+home@sub.example.org', row['email']
  end

  def test_covers_checks_dns_identity_and_fingerprint
    id = imported.fetch('id')
    %w[example.org EXAMPLE.org. www.example.org *.example.org].each { |name| assert Certificates.covers?(id, name) }
    %w[*.sub.example.org www.sub.example.org another.org].each { |name| refute Certificates.covers?(id, name) }
    refute Certificates.covers?(nil, 'localhost')
    refute Certificates.covers?(id, '')
    File.write(Certificates.paths(id).first, pair.first)
    refute Certificates.covers?(id, 'example.org')
  end

  def test_initial_upload_and_replacement_are_atomic
    row = Certificates.placeholder(name: 'Equipment')
    id = row.fetch('id')
    assert_equal 'awaiting_upload', row['status']
    refute Certificates.covers?(id, 'example.org')
    assert_raises(ArgumentError) { Certificates.download(id) }
    pem, key = pair
    assert_raises(ArgumentError) { Certificates.replace(id, fullchain: pem) }
    assert_raises(RuntimeError) { Certificates.replace(id, fullchain: pem, private_key: key) { raise 'nginx failed' } }
    refute File.exist?(Certificates.paths(id).first)
    assert_equal row, Store.get('certificates', id)
    active = Certificates.replace(id, fullchain: pem, private_key: key)
    assert_equal 'ready', active['status']
    assert_equal %w[example.org *.example.org], active['domains']
    assert_equal active, Certificates.replace(id, fullchain: pem)
    new_pem, new_key = pair
    assert_raises(ArgumentError) { Certificates.replace(id, fullchain: new_pem) }
    assert_raises(RuntimeError) do
      Certificates.replace(id, fullchain: new_pem, private_key: new_key) do
        assert_equal new_pem, File.read(Certificates.paths(id).first)
        raise 'nginx failed'
      end
    end
    assert_equal active, Store.get('certificates', id)
    assert_equal [pem, key], Certificates.paths(id).map { |file| File.read(file) }
    other_pem, other_key = pair(['elsewhere.org'])
    assert_raises(ArgumentError) { Certificates.replace(id, fullchain: other_pem, private_key: other_key) }
    result = Certificates.replace(id, fullchain: new_pem, private_key: new_key)
    refute_equal active['sha256'], result['sha256']
    assert_equal [new_pem, new_key], Certificates.paths(id).map { |file| File.read(file) }
  end

  def test_replacement_cannot_drop_an_assigned_alias
    current = imported
    id = current.fetch('id')
    Store.save('hosts', 'domains' => ['alias.example.org'], 'certificate_id' => id)
    pem, key = pair(['example.org'])
    assert_raises(ArgumentError) { Certificates.replace(id, fullchain: pem, private_key: key) }
    assert Certificates.covers?(id, 'alias.example.org')
    assert_equal current, Store.get('certificates', id)
  end

  def test_implicit_domains_and_rejection_of_expired_certificates
    pem, key = pair(%w[example.org www.example.org], internal: false)
    row = Certificates.issue('type' => 'import', 'fullchain' => pem, 'private_key' => key)
    assert_equal %w[example.org www.example.org], row['domains']
    cert = OpenSSL::X509::Certificate.new(pem)
    cert.not_before = Time.now - 200
    cert.not_after = Time.now - 100
    cert.sign(OpenSSL::PKey.read(key), OpenSSL::Digest::SHA256.new)
    assert_raises(ArgumentError) { Certificates.replace(row['id'], fullchain: cert.to_pem) }
    assert_equal pem, File.read(Certificates.paths(row['id']).first)
  end

  def test_download_is_public_by_default_and_explicit_for_keys
    leaf, key = pair
    fullchain = leaf + Certificates.ca_pem
    row = Certificates.issue('type' => 'import', 'domains' => ['example.org'], 'fullchain' => fullchain, 'private_key' => key)
    public = archive(Certificates.download(row['id']))
    assert_equal({ 'cert.pem' => leaf, 'chain.pem' => Certificates.ca_pem, 'fullchain.pem' => fullchain }, public)
    refute_includes public.values.join, 'PRIVATE KEY'
    full = archive(Certificates.download(row['id'], include_private_key: true))
    assert_equal public.merge('privkey.pem' => key), full
    assert_raises(ArgumentError) { Certificates.download(0, include_private_key: true) }
    assert_raises(ArgumentError) { Certificates.download(nil, include_private_key: true) }
    assert_raises(ArgumentError) { Certificates.renew(row['id']) }
    assert_raises(ArgumentError) { Certificates.revoke(row['id']) }
  end

  def test_revoke_confirms_leaf_reason_and_stops_renewal
    row = simulated_acme
    id = row.fetch('id')
    observed = []
    client = Object.new
    client.define_singleton_method(:revoke) do |certificate:, reason:|
      observed << [certificate.to_der, reason, Store.get('certificates', id).fetch('status'), Store.db.in_transaction?]
      true
    end
    Certificates.stub(:client_for, client) do
      assert_raises(ArgumentError) { Certificates.revoke(id, reason: 7) }
      result = Certificates.revoke(id, reason: '4')
      assert_equal 'revoked', result['status']
      assert_equal result, Certificates.revoke(id)
    end
    leaf = OpenSSL::X509::Certificate.new(File.read(Certificates.paths(id).first))
    assert_equal [[leaf.to_der, 4, 'revoking', false]], observed
    refute Certificates.covers?(id, 'example.org')
    assert_raises(ArgumentError) { Certificates.renew(id) }
    assert_raises(ArgumentError) { Certificates.download(id, include_private_key: true) }
    assert_raises(ArgumentError) { Certificates.replace(id, fullchain: leaf.to_pem) }
    refute Certificates.tick
  end

  def test_revocation_rejects_all_live_assignments
    row = simulated_acme
    id = row.fetch('id')
    %w[hosts streams].each do |kind|
      ref = Store.save(kind, 'certificate_id' => id, 'enabled' => false)
      assert_raises(ArgumentError) { Certificates.revoke(id) }
      Store.delete(kind, ref['id'])
    end
    Store.save('settings', Store.settings.merge('management_certificate_id' => id))
    assert_raises(ArgumentError) { Certificates.revoke(id) }
    assert_equal row, Store.get('certificates', id)
  end

  def test_revocation_requires_existing_account_and_never_races_worker
    id = simulated_acme['id']
    Certificates.send(:lock, 'renewal') do
      assert_raises(ArgumentError) { Certificates.revoke(id) }
      assert_equal 'ready', Store.get('certificates', id)['status']
    end
    # The simulated issuance has no real account. Never create one on revoke.
    Acme::Client.stub(:new, ->(**) { flunk 'Attempted to create an ACME client without an account' }) do
      assert_raises(ArgumentError) { Certificates.revoke(id) }
    end
    assert_empty Dir.glob(File.join(Certificates.directory, 'account-*.json'))
    assert_equal 'revoke_failed', Store.get('certificates', id)['status']
  end

  def test_revocation_failure_quarantines_and_retry_recovers
    id = simulated_acme['id']
    client = Object.new
    client.define_singleton_method(:revoke) { |**| raise 'token-do-not-log' }
    Certificates.stub(:client_for, client) do
      error = assert_raises(ArgumentError) { Certificates.revoke(id) }
      refute_includes error.message, 'token-do-not-log'
    end
    row = Store.get('certificates', id)
    assert_equal 'revoke_failed', row['status']
    refute_includes JSON.generate(row), 'token-do-not-log'
    assert_raises(ArgumentError) { Certificates.renew(id) }
    refute Certificates.tick
    client = Object.new
    client.define_singleton_method(:revoke) { |**| raise Acme::Client::Error::AlreadyRevoked }
    Certificates.stub(:client_for, client) do
      assert_equal 'revoked', Certificates.revoke(id)['status']
    end
  end
end
