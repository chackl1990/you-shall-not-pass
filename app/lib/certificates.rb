# frozen_string_literal: true

require 'openssl'
require 'fileutils'
require 'ipaddr'
require 'securerandom'
require 'json'
require 'net/http'
require_relative 'store'
require_relative 'certificate_lifecycle'
require_relative 'acme_requests'
require_relative 'http_challenge'
require_relative 'certificate_activity'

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

  # Angie may read this subtree only. Keep the CA, ACME account secrets,
  # locks and unpublished or retired keypairs outside the shared directory.
  def live_directory
    File.join(directory, 'live')
  end

  def pair_directory(id)
    return File.join(live_directory, 'management') if id.nil?
    id = Integer(id)
    return File.join(live_directory, 'fallback') if id.zero?
    row = Store.get('certificates', id)
    name = row && (row['name'].to_s.empty? ? Array(row['domains']).first : row['name'])
    slug = name.to_s.gsub('*', 'wildcard').gsub(/[^a-zA-Z0-9._-]+/, '-').sub(/\A[.-]+/, '')[0, 120]
    File.join(live_directory, "#{slug.empty? ? 'certificate' : slug}--#{id}")
  end

  def paths(id)
    dir = pair_directory(id)
    %w[fullchain.pem privkey.pem].map { |file| File.join(dir, file) }
  end

  def fallback_paths = paths(0)

  def setup
    raise 'Unsafe certificate directory' if File.symlink?(directory) || File.symlink?(live_directory)
    FileUtils.mkdir_p(live_directory, mode: 0o700)
    # Providers are executable, trusted operator-supplied code. Never require a request parameter.
    [File.expand_path('../providers/dns', __dir__), File.join(Store.data, 'providers/dns')].each do |base|
      Dir.glob(File.join(base, '*.rb')).sort.each { |file| require file }
    end
    unless Store.settings.key?('acme_enabled')
      # Preserve automatic renewal for existing installations on upgrade.
      active = Store.all('certificates').any? do |row|
        row['type'] == 'acme' && row['expires_at'] && !INACTIVE.include?(row['status'])
      end
      set_requests(active)
    end
    migrated = migrate_pairs
    recalculate_renewals
    ensure_management || migrated
  end

  RENEWAL_DIVISORS = [2, 4, 8, 16, 32].freeze

  def renewal_divisor
    Store.settings.fetch('renewal_divisor', 4)
  end

  def renewal_time(started, expires, divisor = renewal_divisor)
    expires - (expires - started) / divisor
  end

  # Older records only stored expiry and the old renewal threshold. Read the
  # actual leaf once, since backdating and short-lived certificates vary.
  def recalculate_renewals(value = nil)
    unless value.nil? || RENEWAL_DIVISORS.any? { |n| n.to_s == value.to_s }
      raise ArgumentError, 'Choose a renewal threshold of 1/2, 1/4, 1/8, 1/16 or 1/32.'
    end
    Store.db.transaction(mode: :immediate) do
      Store.save('settings', Store.settings.merge('renewal_divisor'=>Integer(value))) if value
      divisor = renewal_divisor
      Store.all('certificates').each do |row|
        next if row['type'] == 'import' || INACTIVE.include?(row['status']) || !row['expires_at']
        started = row['valid_from']
        unless started
          begin
            started = OpenSSL::X509::Certificate.new(File.read(paths(row['id']).first)).not_before.to_i
          rescue SystemCallError, OpenSSL::OpenSSLError
            Logbook.management "Certificate ID #{row['id']} · Could not read validity. Previous renewal date retained."
            next
          end
        end
        due = renewal_time(started, row['expires_at'], divisor)
        next if row['valid_from'] == started && row['renew_at'] == due
        row.delete('deferred') if row['status'] == 'ready' && due > Time.now.to_i
        Store.save('certificates', row.merge('valid_from'=>started, 'renew_at'=>due))
      end
    end
  end

  def renewal_due?(leaf)
    renewal_time(leaf.not_before.to_i, leaf.not_after.to_i) <= Time.now.to_i
  end

  def ensure_management
    lock('management') do
      # Keep the management SAN and key off public virtual hosts.
      fallback = fallback_paths.first
      renewed = false
      unless File.exist?(fallback) && !renewal_due?(OpenSSL::X509::Certificate.new(File.read(fallback)))
        cert, key = generate(['localhost'])
        publish(0, cert.to_pem, key)
        renewed = true
      end
      domains = normalize(['localhost', '127.0.0.1', '::1', Store.settings['management_domain']].compact)
      pem, key = paths(nil)
      if File.exist?(pem) && File.exist?(key)
        leaf = OpenSSL::X509::Certificate.new(File.read(pem))
        return renewed if !renewal_due?(leaf) &&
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

  # Only ACME operations are asynchronous. An unvalidated upload never becomes visible to Angie.
  def issue(options)
    CertificateActivity.work! do
      names = options.fetch('domains', [])
      if options['type'] == 'import' && Array(names).empty?
        names = validate_import(fullchain: options['fullchain']).fetch('domains')
      end
      domains = normalize(names)
      row = { 'name' => options['name'].to_s.strip, 'domains' => domains, 'type' => options['type'],
              'status' => 'pending', 'generation' => SecureRandom.hex(16) }
      row['name'] = domains.first if row['name'].empty?
      case row['type']
      when 'acme'
        configure_acme(row, options)
        saved = queue_request(row)
        wake_worker unless saved['deferred']
        return saved
      when 'self_signed', 'internal'
        cert, key = generate(domains, internal: row['type'] == 'internal')
        chain = cert.to_pem
      when 'import'
        key = parse_private_key(options['private_key'])
        chain = options['fullchain'].to_s
      else
        raise ArgumentError, 'Invalid certificate type'
      end
      install(row, chain, key)
    end
  rescue OpenSSL::OpenSSLError
    raise ArgumentError, 'Invalid certificate or private key. Use PEM and an unencrypted private key.'
  end

  def purge(id)
    label = Integer(id).to_s
    target = pair_directory(id)
    Store.db.after_commit do
      FileUtils.rm_rf(target)
      FileUtils.rm_f(File.join(directory, label))
      FileUtils.rm_rf(File.join(directory, '.versions', label))
    end
  end

  # Run from a worker. A crashed worker leaves a pending request for the next run.
  # Return true only if a new keypair needs to be loaded into Angie.
  def tick(check: true, reason: nil)
    lock('renewal', nonblocking: true) do
      changed = check && ensure_management
      rows = Store.all('certificates')
      due = installed = failed = 0
      retry_at = nil
      rows.each do |row|
        next if !check && row['status'] == 'ready' && !row['deferred']
        next if row['status'] == 'ready' && row['renew_at'].to_i > Time.now.to_i
        next if row['type'] == 'import' || INACTIVE.include?(row['status'])
        due += 1
        if !row['deferred'] && row['next_attempt'].to_i > Time.now.to_i
          retry_at = [retry_at, row['next_attempt'].to_i].compact.min
          next
        end
        if row['type'] == 'acme'
          next unless due_acme?(row)
          row = start_request(row)
          next unless row
        end
        begin
          chain, key = if row['type'] == 'acme'
                         order(row)
                       else
                         leaf, local_key = generate(row['domains'], internal: row['type'] == 'internal')
                         [leaf.to_pem, local_key]
                       end
          if install(row, chain, key)
            installed += 1
            changed = true
            request_event(row, 'Certificate installed.') if row['type'] == 'acme'
          end
        rescue StandardError => e
          # Never copy server responses, API keys or provider exceptions to records/logs.
          failed += 1
          failures = row['failures'].to_i + 1
          error = e.is_a?(OrderError) ? e.message : "Certificate operation failed (#{e.class})"
          delay = [300 * (2**[failures - 1, 8].min), 43_200].min
          Store.db.transaction(mode: :immediate) do
            next unless current?(row)
            row = Store.get('certificates', row['id'])
            retry_time = Time.now.to_i + delay
            retry_at = [retry_at, retry_time].compact.min
            Store.save('certificates', row.merge('status' => 'error', 'error' => error,
                                                 'failures' => failures, 'next_attempt' => retry_time))
            if row['type'] == 'acme'
              http = e.message[/\ADNS provider returned HTTP [0-9]{3}\z/] if e.is_a?(OrderError)
              request_event(row, "#{http || 'Order failed'}. Retry scheduled in #{delay}s.")
            end
          end
        ensure
          @active_order_id = nil
        end
      end
      if reason
        certificate_event(nil, "#{reason} certificate check · #{rows.size} records · #{due} due or pending · #{installed} installed · #{failed} failed · threshold 1/#{renewal_divisor}.")
      end
      yield retry_at if block_given?
      changed
    end
  end

  private

  def registry
    @registry ||= {}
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
    certs = checked_chain(chain, key, row['domains'])
    leaf = certs.first
    expires = leaf.not_after.to_i
    started = leaf.not_before.to_i
    updated = row.merge('status' => 'ready', 'leaf_names' => certificate_names(leaf), 'sha256' => fingerprint(leaf), 'expires_at' => expires, 'valid_from' => started,
                        'error' => nil, 'failures' => 0, 'next_attempt' => 0)
    Store.db.transaction(mode: :immediate) do
      next if row['id'] && !current?(row)
      updated['renew_at'] = renewal_time(started, expires)
      if row['id'] && !row['dns_provider'].to_s.empty?
        updated['propagation'] = Store.get('certificates', row['id']).fetch('propagation', 60)
      end
      record = Store.save('certificates', updated)
      publish(record['id'], certs.map(&:to_pem).join, key)
      yield if block_given?
      record
    end
  end

  # The previous named layout used the same parent as private account data.
  # Move complete pairs atomically. Never expose unrelated files or links.
  # Old numbered links are retired only after the new configuration loads.
  def migrate_pairs
    @legacy_pairs = {}
    moved = false
    raise 'Unsafe certificate archive' if File.symlink?(File.join(directory, '.versions'))
    [nil, 0, *Store.all('certificates').map { |row| row.fetch('id') }].each do |id|
      label = id ? Integer(id).to_s : 'management'
      old = File.join(directory, label)
      target = pair_directory(id)
      previous = File.join(directory, File.basename(target))
      raise 'Unexpected certificate link' if File.symlink?(target) || (previous != old && File.symlink?(previous))
      if !File.symlink?(previous) && File.directory?(previous)
        raise 'Certificate migration conflict' if File.exist?(target)
        names = %w[fullchain.pem privkey.pem]
        unless Dir.children(previous).sort == names && names.all? { |name| File.lstat(File.join(previous, name)).file? }
          raise 'Unsafe certificate directory'
        end
        File.rename(previous, target)
        moved = true
      end
      next unless File.symlink?(old)
      relative = File.readlink(old)
      raise 'Unexpected certificate link' unless relative.match?(%r{\A\.versions/#{label}/[0-9a-f]{32}\z})
      src = File.join(directory, relative)
      raise 'Unsafe certificate directory' if File.symlink?(File.dirname(src)) || File.symlink?(src)
      pem, key = %w[fullchain.pem privkey.pem].map do |name|
        File.open(File.join(src, name), File::RDONLY | File::NOFOLLOW, &:read)
      end
      if !File.exist?(target)
        publish(id, pem, OpenSSL::PKey.read(key))
      else
        raise 'Certificate migration conflict' if File.symlink?(target) ||
          paths(id).any? { |file| File.symlink?(file) } ||
          File.read(paths(id).first) != pem ||
          OpenSSL::PKey.read(File.read(paths(id).last)).private_to_der != OpenSSL::PKey.read(key).private_to_der
      end
      @legacy_pairs[old] = relative
    end
    moved || !@legacy_pairs.empty?
  end

  def finish_migration
    @legacy_pairs.each do |old, relative|
      File.unlink(old) if File.symlink?(old) && File.readlink(old) == relative
    end
    @legacy_pairs.clear
  end
  public :finish_migration

  # Linux renameat2(RENAME_EXCHANGE) swaps non-empty directories atomically.
  # Never rewrite one half of a live TLS pair.
  def exchange_pairs(left, right)
    require 'fiddle'
    int = Fiddle::TYPE_INT
    ptr = Fiddle::TYPE_VOIDP
    swap = Fiddle::Function.new(Fiddle::Handle::DEFAULT['renameat2'], [int, ptr, int, ptr, int], int)
    raise SystemCallError.new('Certificate directory exchange', Fiddle.last_error) unless swap.call(-100, left, -100, right, 2).zero?
  end

  def publish(id, fullchain, key)
    target = pair_directory(id)
    raise 'Unexpected certificate link' if File.symlink?(target)
    staging = File.join(directory, ".new-#{SecureRandom.hex(16)}")
    Dir.mkdir(staging, 0o700)
    begin
      File.write(File.join(staging, 'fullchain.pem'), fullchain, perm: 0o644)
      File.write(File.join(staging, 'privkey.pem'), key.private_to_pem, perm: 0o600)
      existing = File.exist?(target)
      existing ? exchange_pairs(staging, target) : File.rename(staging, target)
    rescue StandardError
      FileUtils.remove_entry(staging)
      raise
    end
    Store.db.after_rollback(savepoint: true) do
      exchange_pairs(staging, target) if existing
      FileUtils.remove_entry(existing ? staging : target)
    end
    Store.db.after_commit(savepoint: true) { FileUtils.remove_entry(staging) } if existing
  end

  def configure_acme(row, options)
    raise ArgumentError, 'Accept the ACME terms of service' unless options['terms'] == true
    email = options['email']
    local, _, domain = email.to_s.partition('@')
    dot = domain.index('.', 1)
    unless email.is_a?(String) && !local.empty? && dot && dot < domain.length - 1 &&
           !domain.include?('@') && !email.match?(/\s/)
      raise ArgumentError, 'Supply a valid account email'
    end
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
    if row['status'] == 'revoking' && !File.exist?(file)
      raise OrderError, 'ACME account unavailable'
    end
    unless File.exist?(file)
      save_secret(file, 'key' => OpenSSL::PKey::EC.generate('prime256v1').private_to_pem)
    end
    account = read_secret(file)
    client = Acme::Client.new(private_key: OpenSSL::PKey.read(account.fetch('key')), directory: endpoint,
                              kid: account['kid'], bad_nonce_retry: 2,
                              connection_options: { request: { timeout: 30, open_timeout: 10 } })
    unless account['kid']
      raise OrderError, 'ACME account unavailable' if row['status'] == 'revoking'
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
        dns_challenge(auth, provider, row.fetch('propagation', 60), row)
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
    raise OrderError, 'Missing HTTP-01 challenge' unless challenge && HttpChallenge::TOKEN.match?(challenge.token)
    HttpChallenge.with_token(auth.domain, challenge.token, challenge.file_content) do
      challenge.request_validation
      poll(challenge, 'valid')
    end
  end

  def dns_challenge(auth, provider, propagation, row = nil)
    challenge = auth.dns
    raise OrderError, 'Missing DNS-01 challenge' unless challenge
    domain = auth.domain.to_s
    label = NAME.match?(domain) ? "_acme-challenge.#{domain}" : 'challenge record'
    request_event(row, "Creating TXT record for #{label}.") if row
    record = provider.create_txt("#{challenge.record_name}.#{auth.domain}", challenge.record_content)
    propagation = Store.get('certificates', row['id'])&.fetch('propagation', propagation) || propagation if row
    request_event(row, "TXT record created. Waiting #{propagation}s for propagation.") if row
    row ? wait_for_dns(row, propagation) : sleep(propagation)
    request_event(row, 'Requesting DNS validation.') if row
    challenge.request_validation
    poll(challenge, 'valid')
    request_event(row, 'DNS validation passed.') if row
  rescue StandardError
    request_event(row, record ? 'DNS validation failed.' : 'DNS TXT creation failed.') if row
    raise
  ensure
    if record
      request_event(row, 'Removing TXT record.') if row
      begin
        result = provider.delete_txt(record)
      rescue StandardError
        request_event(row, 'TXT cleanup failed. Check the DNS zone.') if row
        raise
      end
      request_event(row, result == :retained ? 'Provider retains the TXT value until rotation.' : 'TXT record removed.') if row
    end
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

    def request(method, path, body: nil, headers: {}, form: nil, raw: false, missing: false, endpoint: nil, wire: nil, media: nil, response_headers: nil, capture_redirect: false)
      host = endpoint || self.class::HOST
      req = method.new(path, headers.merge('Content-Type' => 'application/json', 'Accept' => 'application/json'))
      raise ArgumentError, 'Cannot combine JSON and form data' if body && form
      req.body = JSON.generate(body) if body
      req.body = wire if wire
      req['Content-Type'] = media if media
      req.set_form_data(form) if form
      http = Net::HTTP.new(host, 443, nil)
      http.use_ssl = true
      http.open_timeout = 10
      http.read_timeout = http.write_timeout = 20
      response = http.request(req)
      return nil if missing && response.code == '404'
      response_headers&.merge!(response.to_hash)
      return '' if capture_redirect && response_headers && %w[302 303].include?(response.code)
      raise OrderError, 'DNS provider response too large' if response.body.to_s.bytesize > 4_194_304
      raise OrderError, "DNS provider returned HTTP #{response.code}" unless response.is_a?(Net::HTTPSuccess)
      return response.body.to_s if raw
      response.body.to_s.empty? ? {} : JSON.parse(response.body)
    rescue JSON::ParserError
      raise OrderError, 'Malformed DNS API response'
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

require_relative 'dns_native'
