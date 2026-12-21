# frozen_string_literal: true

require 'openssl'
require 'fileutils'
require 'ipaddr'
require 'securerandom'
require 'json'
require 'net/http'
require_relative 'store'

module Certificates
  extend self

  DAY = 86_400
  ACME = 'https://acme-v02.api.letsencrypt.org/directory'
  STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory'
  NAME = /\A(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\z/
  class OrderError < StandardError; end

  def directory
    File.join(Store.data, 'certificates')
  end

  def paths(id)
    label = id.nil? ? 'management' : Integer(id).to_s
    %w[fullchain.pem privkey.pem].map { |file| File.join(directory, label, file) }
  end

  def fallback_paths = paths(0)

  def setup
    FileUtils.mkdir_p(directory, mode: 0o700)
    FileUtils.mkdir_p(challenge_dir, mode: 0o755)
    # Providers are executable, trusted operator-supplied code. Never require a request parameter.
    [File.expand_path('../providers/dns', __dir__), File.join(Store.data, 'providers/dns')].each do |base|
      Dir.glob(File.join(base, '*.rb')).sort.each { |file| require file }
    end
    ensure_management
  end

  def ensure_management
    lock('management') do
      # Keep the management SAN and key off public virtual hosts.
      fallback = fallback_paths.first
      renewed = false
      unless File.exist?(fallback) && OpenSSL::X509::Certificate.new(File.read(fallback)).not_after > Time.now + 30 * DAY
        cert, key = generate(['localhost'])
        publish(0, cert.to_pem, key)
        renewed = true
      end
      domains = normalize(['localhost', '127.0.0.1', '::1', Store.settings['management_domain']].compact)
      pem, key = paths(nil)
      if File.exist?(pem) && File.exist?(key)
        leaf = OpenSSL::X509::Certificate.new(File.read(pem))
        return renewed if leaf.not_after > Time.now + 30 * DAY &&
                        domains.all? { |domain| OpenSSL::SSL.verify_certificate_identity(leaf, domain) }
      end
      cert, private_key = generate(domains)
      publish(nil, cert.to_pem, private_key)
      true
    end
  end

  def providers
    registry.transform_values { |klass| { 'name' => klass::LABEL, 'fields' => klass::FIELDS } }
  end

  def register(slug, klass)
    raise ArgumentError, 'Duplicate DNS provider' if registry.key?(slug)
    registry[slug] = klass
  end

  def ca_pem
    authority.first.to_pem
  end

  # Only ACME operations are asynchronous. An unvalidated upload never becomes visible to Nginx.
  def issue(options)
    domains = normalize(options.fetch('domains', []))
    row = { 'name' => options['name'].to_s.strip, 'domains' => domains, 'type' => options['type'],
            'status' => 'pending', 'generation' => SecureRandom.hex(16) }
    row['name'] = domains.first if row['name'].empty?
    case row['type']
    when 'acme'
      configure_acme(row, options)
      return Store.save('certificates', row)
    when 'self_signed', 'internal'
      cert, key = generate(domains, internal: row['type'] == 'internal')
      chain = cert.to_pem
    when 'import'
      key = OpenSSL::PKey.read(options['private_key'].to_s, '')
      chain = options['fullchain'].to_s
    else
      raise ArgumentError, 'Invalid certificate type'
    end
    install(row, chain, key)
  rescue OpenSSL::OpenSSLError
    raise ArgumentError, 'Invalid certificate or private key. Use PEM and an unencrypted private key.'
  end

  def renew(id)
    row = Store.get('certificates', id)
    raise ArgumentError, 'Unknown certificate' unless row
    raise ArgumentError, 'Imported certificates require replacement' if row['type'] == 'import'
    Store.save('certificates', row.merge('status' => 'pending', 'next_attempt' => 0, 'failures' => 0))
  end

  def purge(id)
    label = Integer(id).to_s
    FileUtils.rm_f(File.join(directory, label))
    FileUtils.rm_rf(File.join(directory, '.versions', label))
  end

  # Run from a worker. A crashed worker leaves a pending request for the next run.
  # Return true only if a new keypair needs to be loaded into Nginx.
  def tick
    lock('renewal', nonblocking: true) do
      changed = ensure_management
      Store.all('certificates').each do |row|
        next if row['type'] == 'import'
        next if row['next_attempt'].to_i > Time.now.to_i
        next if row['status'] == 'ready' && row['renew_at'].to_i > Time.now.to_i
        begin
          chain, key = if row['type'] == 'acme'
                         order(row)
                       else
                         leaf, local_key = generate(row['domains'], internal: row['type'] == 'internal')
                         [leaf.to_pem, local_key]
                       end
          changed = true if install(row, chain, key)
        rescue StandardError => e
          # Never copy server responses, API keys or provider exceptions to records/logs.
          failures = row['failures'].to_i + 1
          error = e.is_a?(OrderError) ? e.message : "Certificate operation failed (#{e.class})"
          delay = [300 * (2**[failures - 1, 8].min), 43_200].min
          Store.db.transaction(mode: :immediate) do
            next unless current?(row)
            Store.save('certificates', row.merge('status' => 'error', 'error' => error,
                                                 'failures' => failures, 'next_attempt' => Time.now.to_i + delay))
          end
        end
      end
      changed
    end
  end

  private

  def registry
    @registry ||= {}
  end

  def challenge_dir
    File.join(Store.data, 'acme/.well-known/acme-challenge')
  end

  def lock(name, nonblocking: false)
    File.open(File.join(directory, ".#{name}.lock"), File::RDWR | File::CREAT, 0o600) do |file|
      return false unless file.flock(nonblocking ? File::LOCK_EX | File::LOCK_NB : File::LOCK_EX)
      yield
    end
  end

  def normalize(names)
    names = names.split(/[\s,]+/) if names.is_a?(String)
    domains = Array(names).map { |d| d.to_s.downcase.strip.delete_suffix('.') }.reject(&:empty?).uniq
    raise ArgumentError, 'Supply 1 to 100 DNS names or IP addresses' unless (1..100).cover?(domains.length)
    domains.each do |name|
      raise ArgumentError, 'Invalid DNS name' unless name.bytesize <= 253 && (NAME.match?(name) || ip?(name))
    end
    domains
  end

  def ip?(name)
    return false if name.match?(/[\[\]%\/]/)
    IPAddr.new(name)
    true
  rescue IPAddr::Error
    false
  end

  def generate(names, ca: false, internal: false)
    root, signer = authority if internal
    key = OpenSSL::PKey::EC.generate('prime256v1')
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = SecureRandom.random_number(2**159 - 1) + 1
    cn = ca ? 'Local CA' : (names.first.bytesize <= 64 ? names.first : 'Service')
    cert.subject = OpenSSL::X509::Name.new([['CN', cn]])
    cert.issuer = root ? root.subject : cert.subject
    cert.public_key = key
    cert.not_before = Time.now - 300
    cert.not_after = Time.now + (ca ? 3650 : 365) * DAY
    if root
      cert.not_after = [cert.not_after, root.not_after].min
      raise ArgumentError, 'Internal CA renewal required' if cert.not_after < Time.now + DAY
    end
    ext = OpenSSL::X509::ExtensionFactory.new
    ext.subject_certificate = cert
    ext.issuer_certificate = root || cert
    cert.add_extension(ext.create_extension('basicConstraints', ca ? 'CA:TRUE,pathlen:0' : 'CA:FALSE', true))
    cert.add_extension(ext.create_extension('keyUsage', ca ? 'keyCertSign,cRLSign' : 'digitalSignature', true))
    cert.add_extension(ext.create_extension('subjectKeyIdentifier', 'hash'))
    cert.add_extension(ext.create_extension('authorityKeyIdentifier', 'keyid:always'))
    unless ca
      cert.add_extension(ext.create_extension('extendedKeyUsage', 'serverAuth'))
      san = names.map { |d| "#{ip?(d) ? 'IP' : 'DNS'}:#{d}" }.join(',')
      cert.add_extension(ext.create_extension('subjectAltName', san))
    end
    cert.sign(signer || key, OpenSSL::Digest::SHA256.new)
    [cert, key]
  end

  def authority
    lock('root') do
      file = File.join(directory, 'ca.json')
      unless File.exist?(file)
        root, key = generate([], ca: true)
        save_secret(file, 'pem' => root.to_pem, 'key' => key.private_to_pem)
      end
      data = read_secret(file)
      [OpenSSL::X509::Certificate.new(data.fetch('pem')), OpenSSL::PKey.read(data.fetch('key'))]
    end
  end

  def save_secret(path, data)
    temp = "#{path}.#{SecureRandom.hex(8)}"
    File.open(temp, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |io| io.write(Store.encrypt(JSON.generate(data))) }
    File.rename(temp, path)
  ensure
    FileUtils.rm_f(temp)
  end

  def read_secret(path)
    JSON.parse(Store.decrypt(File.read(path)))
  end

  def current?(row)
    record = Store.get('certificates', row['id'])
    record && record['generation'] == row['generation']
  end

  def install(row, chain, key)
    certs = chain.scan(/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/m)
                 .map { |pem| OpenSSL::X509::Certificate.new(pem) }
    leaf = certs.first
    raise ArgumentError, 'Unsupported private key' unless key.is_a?(OpenSSL::PKey::RSA) || key.is_a?(OpenSSL::PKey::EC)
    raise ArgumentError, 'Private key does not match certificate' unless leaf && key.private? && leaf.check_private_key(key)
    constraints = leaf.extensions.find { |extension| extension.oid == 'basicConstraints' }
    raise ArgumentError, 'A CA cannot be used as a server certificate' if constraints&.value&.include?('CA:TRUE')
    raise ArgumentError, 'Certificate is not currently valid' unless certs.all? { |c| Time.now.between?(c.not_before, c.not_after) }
    raise ArgumentError, 'Invalid certificate chain order' unless certs.each_cons(2).all? { |a, b| a.issuer == b.subject && a.verify(b.public_key) }
    row['domains'].each do |name|
      test_name = name.sub(/\A\*\./) { "#{SecureRandom.hex(16)}." }
      raise ArgumentError, "Certificate does not cover #{name}" unless OpenSSL::SSL.verify_certificate_identity(leaf, test_name)
    end
    expires = leaf.not_after.to_i
    lifetime = expires - leaf.not_before.to_i
    renew_at = expires - lifetime / (lifetime <= 10 * DAY ? 2 : 3)
    updated = row.merge('status' => 'ready', 'expires_at' => expires, 'renew_at' => renew_at,
                        'error' => nil, 'failures' => 0, 'next_attempt' => 0)
    Store.db.transaction(mode: :immediate) do
      next if row['id'] && !current?(row)
      record = Store.save('certificates', updated)
      publish(record['id'], certs.map(&:to_pem).join, key)
      record
    end
  end

  # Nginx always opens a matching pair after a version switch. Never modify a live key in place.
  def publish(id, fullchain, key)
    label = id ? Integer(id).to_s : 'management'
    relative = File.join('.versions', label, SecureRandom.hex(16))
    dir = File.join(directory, relative)
    temp = File.join(directory, ".new-#{SecureRandom.hex(16)}")
    FileUtils.mkdir_p(dir, mode: 0o700)
    File.write(File.join(dir, 'fullchain.pem'), fullchain, perm: 0o644)
    File.write(File.join(dir, 'privkey.pem'), key.private_to_pem, perm: 0o600)
    File.symlink(relative, temp)
    File.rename(temp, File.join(directory, label))
  ensure
    FileUtils.rm_f(temp) if temp
  end

  def configure_acme(row, options)
    raise ArgumentError, 'Accept the ACME terms of service' unless options['terms'] == true
    raise ArgumentError, 'Supply a valid account email' unless /\A[^\s@]+@[^\s@]+\.[^\s@]+\z/.match?(options['email'].to_s)
    raise ArgumentError, 'ACME requires DNS names' if row['domains'].any? { |name| ip?(name) }
    row.merge!('email' => options['email'], 'staging' => options['staging'] == true,
               'dns_provider' => options['dns_provider'].to_s, 'terms' => true)
    if row['dns_provider'].empty?
      raise ArgumentError, 'Wildcards require DNS-01' if row['domains'].any? { |name| name.start_with?('*.') }
      return
    end
    provider = registry.fetch(row['dns_provider']) { raise ArgumentError, 'Unknown DNS provider' }
    credentials = options['dns_credentials']
    credentials = JSON.parse(credentials) if credentials.is_a?(String)
    provider.new(credentials)
    row['credentials_encrypted'] = Store.encrypt(JSON.generate(credentials))
    row['propagation'] = Integer(options['propagation'] || 60)
    raise ArgumentError, 'Propagation must be between 0 and 900 seconds' unless (0..900).cover?(row['propagation'])
  rescue JSON::ParserError
    raise ArgumentError, 'DNS credentials must be a JSON object'
  end

  def client_for(row)
    require 'acme-client'
    endpoint = row['staging'] ? STAGING : ACME
    file = File.join(directory, "account-#{OpenSSL::Digest::SHA256.hexdigest(endpoint + row.fetch('email'))}.json")
    unless File.exist?(file)
      save_secret(file, 'key' => OpenSSL::PKey::EC.generate('prime256v1').private_to_pem)
    end
    account = read_secret(file)
    client = Acme::Client.new(private_key: OpenSSL::PKey.read(account.fetch('key')), directory: endpoint,
                              kid: account['kid'], bad_nonce_retry: 2,
                              connection_options: { request: { timeout: 30, open_timeout: 10 } })
    unless account['kid']
      client.new_account(contact: "mailto:#{row.fetch('email')}", terms_of_service_agreed: row.fetch('terms'))
      save_secret(file, account.merge('kid' => client.kid))
    end
    client
  end

  def order(row)
    client = client_for(row)
    request = client.new_order(identifiers: row.fetch('domains'))
    unless row['dns_provider'].empty?
      provider = registry.fetch(row['dns_provider']).new(JSON.parse(Store.decrypt(row.fetch('credentials_encrypted'))))
    end
    request.authorizations.each do |auth|
      next if auth.status == 'valid'
      if provider
        dns_challenge(auth, provider, row.fetch('propagation'))
      else
        http_challenge(auth)
      end
    end
    poll(request, 'ready')
    key = OpenSSL::PKey::EC.generate('prime256v1')
    csr = Acme::Client::CertificateRequest.new(private_key: key, names: row.fetch('domains'))
    request.finalize(csr: csr)
    poll(request, 'valid')
    [request.certificate, key]
  end

  def poll(resource, desired)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 180
    until resource.status == desired
      raise OrderError, 'ACME validation failed' unless %w[pending processing ready].include?(resource.status)
      raise OrderError, 'ACME validation timed out' if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
      sleep 2
      resource.reload
    end
  end

  def http_challenge(auth)
    challenge = auth.http
    raise OrderError, 'Missing HTTP-01 challenge' unless challenge && /\A[A-Za-z0-9_-]+\z/.match?(challenge.token)
    file = File.join(challenge_dir, challenge.token)
    File.write(file, challenge.file_content, perm: 0o644)
    File.chmod(0o644, file)
    challenge.request_validation
    poll(challenge, 'valid')
  ensure
    FileUtils.rm_f(file) if file
  end

  def dns_challenge(auth, provider, propagation)
    challenge = auth.dns
    raise OrderError, 'Missing DNS-01 challenge' unless challenge
    record = provider.create_txt("#{challenge.record_name}.#{auth.domain}", challenge.record_content)
    sleep propagation
    challenge.request_validation
    poll(challenge, 'valid')
  ensure
    provider.delete_txt(record) if record
  end

  class DNSProvider
    def initialize(credentials)
      required = self.class::FIELDS
      unless credentials.is_a?(Hash) && required.all? { |f| credentials[f].is_a?(String) && !credentials[f].strip.empty? && !credentials[f].match?(/[\r\n]/) }
        raise ArgumentError, "DNS provider requires #{required.join(', ')}"
      end
      @credentials = credentials
    end

    private

    def request(method, path, body: nil, headers: {})
      host = self.class::HOST
      req = method.new(path, headers.merge('Content-Type' => 'application/json', 'Accept' => 'application/json'))
      req.body = JSON.generate(body) if body
      http = Net::HTTP.new(host, 443, nil)
      http.use_ssl = true
      http.open_timeout = 10
      http.read_timeout = http.write_timeout = 20
      response = http.request(req)
      raise OrderError, "DNS provider returned HTTP #{response.code}" unless response.is_a?(Net::HTTPSuccess)
      response.body.to_s.empty? ? {} : JSON.parse(response.body)
    end

    def bearer
      { 'Authorization' => "Bearer #{@credentials.fetch('api_token')}" }
    end

    def record_id(value)
      raise OrderError, 'Invalid provider identifier' unless /\A[a-zA-Z0-9_-]+\z/.match?(value.to_s)
      value.to_s
    end

    def zone
      name = @credentials.fetch('zone').downcase
      raise ArgumentError, 'Invalid DNS zone' unless NAME.match?(name) && !name.include?('*')
      name
    end

    def relative_name(name)
      raise ArgumentError, 'Record outside configured DNS zone' unless name.end_with?(".#{zone}")
      name.delete_suffix(".#{zone}")
    end
  end

  # Token-based APIs returning a single record identifier for a subsequent DELETE.
  class RecordProvider < DNSProvider
    def create_txt(name, value)
      data = attributes(relative_name(name), value)
      result = request(Net::HTTP::Post, collection, body: data, headers: bearer)
      record_id(result.dig(*self.class::ID_PATH))
    end

    def delete_txt(id)
      request(Net::HTTP::Delete, "#{collection}/#{record_id(id)}", headers: bearer)
    end
  end
end
