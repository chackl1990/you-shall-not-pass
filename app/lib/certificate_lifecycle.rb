# frozen_string_literal: true

# Administrative service methods. HTTP callers must authenticate administrators
# before accessing these methods. Never serialize complete records in responses.
module Certificates
  INACTIVE = %w[awaiting_upload revoking revoke_failed revoked].freeze
  # Separate the header whitespace from the first base64 byte. Anchor each
  # certificate at the previous block's end so malformed input fails in place.
  CERTIFICATE_PEM = /\G\s*(-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+\/=][A-Za-z0-9+\/=\s]*-----END CERTIFICATE-----)/
  KEY_PEM = /\A\s*-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----\s+[A-Za-z0-9+\/=][A-Za-z0-9+\/=\s]*-----END \1-----\s*\z/
  REVOCATION_REASONS = [0, 1, 4, 5].freeze

  # NPM creates a certificate record before sending a separate multipart upload.
  def placeholder(name:, domains: [])
    raise ArgumentError, 'A display name is required' if name.to_s.strip.empty?
    names = Array(domains).empty? ? [] : normalize(domains)
    Store.save('certificates', 'name' => name.to_s.strip, 'domains' => names, 'type' => 'import',
               'generation' => SecureRandom.hex(16), 'status' => 'awaiting_upload')
  end

  # Match all sources to one valid certificate. Compare DNS labels, never
  # a suffix alone. A wildcard covers one level, excluding the apex.
  def preferred(sources)
    names = Array(sources).map { |source| source.to_s.partition('/').first.downcase.delete_suffix('.') }.uniq
    return if names.empty? || names.any?(&:empty?)
    wildcards = names.filter_map do |name|
      next if ip?(name) || !name.include?('.')
      "*.#{name.partition('.').last}"
    end
    candidates = Store.all('certificates').filter_map do |row|
      next unless row['status'] == 'ready'
      patterns = row['leaf_names']
      unless patterns
        # Older imports can specify just a subset of the actual SANs.
        patterns = certificate_names(parse_chain(read_pem(paths(row['id']).first)).first)
      end
      patterns = patterns.map(&:downcase)
      next unless names.all? { |name| patterns.include?(name) || (!ip?(name) && patterns.include?("*.#{name.partition('.').last}")) }
      [patterns.intersect?(wildcards) ? 0 : 1, -row['expires_at'].to_i, row['id'], row]
    rescue ArgumentError, TypeError
      next
    end
    candidates.sort.each do |_, _, _, row|
      chain, key = paths(row.fetch('id'))
      next unless File.file?(key)
      leaf = checked_chain(read_pem(chain), nil, names).first
      next if row['sha256'] && row['sha256'] != fingerprint(leaf)
      return row['id']
    rescue ArgumentError, TypeError
      next
    end
    nil
  end

  def covers?(id, name) = valid_server_certificate?(id, names: [name])

  def valid_server_certificate?(id, names:)
    row = certificate!(id)
    ensure_active!(row)
    chain = read_pem(paths(row.fetch('id')).first)
    leaf = checked_chain(chain, nil, names && normalize(names)).first
    !row['sha256'] || row['sha256'] == fingerprint(leaf)
  rescue ArgumentError, TypeError
    false
  end

  def validate_key(private_key)
    parse_private_key(private_key)
    true
  end

  # Inspection is side effect free, including when a key is supplied.
  def validate_import(fullchain:, private_key: nil, domains: nil, intermediate: false)
    key = parse_private_key(private_key) unless private_key.nil?
    certs = checked_chain(fullchain, key, domains && normalize(domains), intermediate: intermediate)
    leaf = certs.first
    {
      'cn' => common_name(leaf),
      'domains' => intermediate ? [] : certificate_names(leaf),
      'issuer' => leaf.issuer.to_s(OpenSSL::X509::Name::RFC2253),
      'dates' => { 'from' => leaf.not_before.to_i, 'to' => leaf.not_after.to_i },
      'expires_at' => leaf.not_after.to_i,
      'sha256' => fingerprint(leaf)
    }
  end

  # Pass { Proxy.apply } so an Nginx validation/reload failure rolls back the
  # active keypair together with its SQLite record.
  def replace(id, fullchain:, private_key: nil, &activate)
    CertificateActivity.work! do
      certificate_transaction do
        row = certificate!(id)
        raise ArgumentError, 'Only imported certificates can be replaced' unless row['type'] == 'import'
        if private_key.nil?
          raise ArgumentError, 'A private key is required for the initial upload' if row['status'] == 'awaiting_upload'
          private_key = read_pem(paths(row['id']).last)
        end
        key = parse_private_key(private_key)
        if row.fetch('domains').empty?
          names = validate_import(fullchain: fullchain).fetch('domains')
          row['domains'] = normalize(names)
        end
        assigned = assigned_names(row['id'])
        checked_chain(fullchain, key, assigned) unless assigned.empty?
        install(row, fullchain, key, &activate)
      end
    end
  end

  # All file names are fixed. No user-controlled names or temporary files.
  # Key export must be explicitly requested by the authenticated caller.
  def download(id, include_private_key: false)
    require 'zip'
    files = certificate_transaction do
      row = certificate!(id)
      ensure_active!(row)
      chain_file, key_file = paths(row.fetch('id'))
      certs = parse_chain(read_pem(chain_file))
      entry = { 'cert.pem' => certs.first.to_pem, 'fullchain.pem' => certs.map(&:to_pem).join }
      entry['chain.pem'] = certs.drop(1).map(&:to_pem).join if certs.length > 1
      if include_private_key == true
        key = parse_private_key(read_pem(key_file))
        raise ArgumentError, 'Stored certificate and key do not match' unless certs.first.check_private_key(key)
        entry['privkey.pem'] = key.private_to_pem
      end
      entry
    end
    Zip::OutputStream.write_buffer do |archive|
      files.each do |name, content|
        entry = Zip::Entry.new('', name)
        entry.unix_perms = 0o600
        archive.put_next_entry(entry)
        archive.write(content)
      end
    end.string
  end

  # Renewal is asynchronous. Multiple clicks coalesce into one pending job.
  def renew(id)
    certificate_transaction do
      row = certificate!(id)
      raise ArgumentError, 'Imported certificates require replacement' if row['type'] == 'import'
      ensure_active!(row)
      queue_request(row.merge('status' => 'pending', 'error' => nil, 'next_attempt' => 0, 'failures' => 0))
    end.tap { |saved| wake_worker unless saved['deferred'] }
  end

  # Keep the renewal worker out of a revocation and release SQLite before
  # network I/O. Revoking is durable, so a failed or interrupted request cannot
  # trigger renewal or assignment. Retrying is safe even if the CA already acted.
  def revoke(id, reason: 0)
    CertificateActivity.work! do
      require 'acme-client'
      raise ArgumentError, 'Invalid revocation reason' unless REVOCATION_REASONS.map(&:to_s).include?(reason.to_s)
      raise ArgumentError, 'Revocation requires its own transaction' if Store.db.in_transaction?
      result = lock('renewal', nonblocking: true) do
        raise ArgumentError, "Let's Encrypt requests are switched off. Enable them before revoking." unless requests_enabled?
        record, leaf = reserve_revocation(id, reason.to_i)
        next record if record['status'] == 'revoked'
        begin
          ok = client_for(record).revoke(certificate: leaf, reason: record.fetch('revocation_reason'))
        rescue Acme::Client::Error::AlreadyRevoked
          ok = true
        rescue StandardError
          ok = false
        end
        if ok
          Store.save('certificates', record.merge('status' => 'revoked', 'revoked_at' => Time.now.to_i))
        else
          message = 'Revocation could not be confirmed. Verify the issuing account and retry.'
          Store.save('certificates', record.merge('status' => 'revoke_failed', 'error' => message))
          raise ArgumentError, message
        end
      end
      result || raise(ArgumentError, 'Certificate worker busy. Retry shortly.')
    end
  end

  private

  def certificate_transaction(&block)
    Store.db.transaction(mode: :immediate, savepoint: true, &block)
  rescue Sequel::DatabaseError => e
    raise e.wrapped_exception if e.wrapped_exception.is_a?(ArgumentError)
    raise
  end

  def certificate!(id)
    row = Store.get('certificates', id)
    raise ArgumentError, 'Unknown certificate' unless row
    row
  end

  def ensure_active!(row)
    raise ArgumentError, 'Certificate unavailable' if INACTIVE.include?(row['status'])
  end

  def read_pem(file)
    File.binread(file, 524_289)
  rescue SystemCallError
    raise ArgumentError, 'Certificate material unavailable'
  end

  def fingerprint(leaf)
    OpenSSL::Digest::SHA256.hexdigest(leaf.to_der)
  end

  def common_name(leaf)
    leaf.subject.to_a.find { |attr| attr.first == 'CN' }&.at(1).to_s.encode('UTF-8', invalid: :replace, undef: :replace)
  end

  def certificate_names(leaf)
    san = leaf.extensions.find { |ext| ext.oid == 'subjectAltName' }
    return [common_name(leaf)].reject(&:empty?) unless san
    OpenSSL::ASN1.decode(san.value_der).value.filter_map do |value|
      next unless value.tag_class == :CONTEXT_SPECIFIC
      case value.tag
      when 2 then value.value.downcase
      when 7 then IPAddr.new_ntoh(value.value).to_s
      end
    end.uniq
  rescue OpenSSL::OpenSSLError, IPAddr::Error
    raise ArgumentError, 'Malformed subject alternative names'
  end

  def parse_private_key(input)
    unless input.is_a?(String) && input.bytesize <= 65_536 && input.ascii_only? && input.match?(KEY_PEM)
      raise ArgumentError, 'Supply one unencrypted RSA or EC private key in PEM format'
    end
    key = OpenSSL::PKey.read(input.strip, '')
    supported = key.is_a?(OpenSSL::PKey::RSA) || key.is_a?(OpenSSL::PKey::EC)
    raise ArgumentError, 'Invalid or unsupported private key' unless supported && key.private?
    key
  rescue OpenSSL::OpenSSLError
    raise ArgumentError, 'Invalid private key'
  end

  def parse_chain(input)
    unless input.is_a?(String) && input.bytesize <= 524_288 && input.ascii_only?
      raise ArgumentError, 'Expected a PEM certificate chain of at most 512 KiB'
    end
    blocks = []
    offset = 0
    while blocks.size < 20 && (match = CERTIFICATE_PEM.match(input, offset))
      blocks << match[1]
      offset = match.end(0)
    end
    unless blocks.any? && input.byteslice(offset..).match?(/\A\s*\z/)
      raise ArgumentError, 'Expected one PEM server certificate followed by optional intermediates'
    end
    certs = blocks.map { |pem| OpenSSL::X509::Certificate.new(pem) }
    raise ArgumentError, 'Duplicate certificate in chain' unless certs.map(&:to_der).uniq.size == certs.size
    certs
  rescue OpenSSL::OpenSSLError
    raise ArgumentError, 'Invalid certificate'
  end

  def ca_certificate?(cert)
    cert.extensions.any? { |ext| ext.oid == 'basicConstraints' && ext.value.include?('CA:TRUE') }
  end

  def checked_chain(fullchain, key, names, intermediate: false)
    certs = parse_chain(fullchain)
    leaf = certs.first
    if key && !leaf.check_private_key(key)
      raise ArgumentError, 'Private key does not match certificate'
    end
    if intermediate != ca_certificate?(leaf)
      raise ArgumentError, intermediate ? 'Expected an intermediate CA' : 'A CA cannot be used as a server certificate'
    end
    now = Time.now
    raise ArgumentError, 'Certificate is not currently valid' unless certs.all? { |c| now >= c.not_before && now < c.not_after }
    certs.each_cons(2) do |child, issuer|
      unless ca_certificate?(issuer) && child.issuer == issuer.subject && child.verify(issuer.public_key)
        raise ArgumentError, 'Invalid certificate chain order or signature'
      end
    end
    unless intermediate
      # Check server purpose and supplied intermediates only. An imported root
      # may be private. No system trust-store membership is asserted here.
      check = OpenSSL::X509::Store.new
      check.flags = OpenSSL::X509::V_FLAG_PARTIAL_CHAIN | OpenSSL::X509::V_FLAG_CHECK_SS_SIGNATURE
      check.purpose = OpenSSL::X509::PURPOSE_SSL_SERVER
      check.add_cert(certs.last)
      raise ArgumentError, 'Invalid TLS server certificate chain' unless check.verify(leaf, certs.drop(1))
      Array(names).each do |name|
        matches = if name.start_with?('*.')
                    certificate_names(leaf).include?(name)
                  else
                    OpenSSL::SSL.verify_certificate_identity(leaf, name)
                  end
        raise ArgumentError, "Certificate does not cover #{name}" unless matches
      end
    end
    certs
  rescue OpenSSL::OpenSSLError
    raise ArgumentError, 'Invalid certificate or chain'
  end

  def assigned_names(id)
    names = Store.all('hosts').select { |h| h['certificate_id'] == id }.flat_map { |h| h['domains'] }
    names.concat(Store.all('streams').filter_map { |s| s['auth_domain'] if s['certificate_id'] == id })
    settings = Store.settings
    names << settings['management_domain'] if settings['management_certificate_id'] == id
    names.compact.map { |name| name.partition('/').first.strip.downcase.delete_suffix('.') }.reject(&:empty?).uniq
  end

  def reserve_revocation(id, reason)
    certificate_transaction do
      row = certificate!(id)
      raise ArgumentError, 'Only ACME certificates can be revoked' unless row['type'] == 'acme'
      next [row, nil] if row['status'] == 'revoked'
      used = Store.settings['management_certificate_id'] == row['id'] ||
             %w[hosts streams].any? { |kind| Store.all(kind).any? { |r| r['certificate_id'] == row['id'] } }
      raise ArgumentError, 'Detach this certificate before revocation' if used
      leaf = parse_chain(read_pem(paths(row['id']).first)).first
      if row['sha256'] && row['sha256'] != fingerprint(leaf)
        raise ArgumentError, 'The certificate has changed. Check the stored version before revocation.'
      end
      revoking = row.merge('status' => 'revoking', 'revocation_reason' => reason,
                           'sha256' => fingerprint(leaf), 'error' => nil)
      [Store.save('certificates', revoking), leaf]
    end
  end
end
