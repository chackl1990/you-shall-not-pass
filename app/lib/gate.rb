require_relative 'management'

module Gate
  extend self
  def setup
    # Grants are ephemeral. Replace pre-session grants during an upgrade.
    if Store.db.table_exists?(:leases) && !Store.db[:leases].columns.include?(:session)
      Store.db.drop_table(:leases)
    end
    Store.db.create_table?(:leases) do
      String :token, primary_key: true
      Integer :stream
      String :ip
      String :session, null: false
      Integer :expires
      index %i[stream ip]
    end
  end

  # Route and authentication changes require fresh browser grants. Network
  # rules are checked on each authorization, including network-only grants.
  def grants_changed?(old, record)
    fields = %w[login auth_domain timeout totp_keys user_list_ids]
    StreamControl.route(old) != StreamControl.route(record) || old.values_at(*fields) != record.values_at(*fields)
  end

  def clear_leases(id)
    Store.db.transaction(mode: :immediate) do
      removed = Store.db[:leases].where(stream: Integer(id)).delete
      Identity.identities.where(scope: "streams:#{id}").delete
      Store.stream_access_changed if removed.positive?
    end
  end

  # A network exception can satisfy the credential policy. It must not turn
  # an authenticated stream into an always-open port. Only the derived copy
  # used for this request can carry an IP-only session.
  def stream_context(stream, ip, decision)
    stream.merge('skip_otp'=>Access.skip_otp?(stream, ip),
                 'network_grant_ip'=>(ip if decision == :allow && Proxy.login?(stream)))
  end

  def stream_allowed?(id, ip)
    stream, settings = Store.service_policy('streams', id)
    return false unless stream && stream['enabled']
    decision = Access.check(stream, ip, scope: "streams:#{id}", settings: settings)
    return false unless %i[allow login].include?(decision)
    return decision == :allow unless Proxy.login?(stream)
    now = Time.now.to_i
    stream = stream_context(stream, ip, decision)
    Store.db[:leases].where(stream: id, ip: ip).where { expires > now }.any? do |grant|
      ticket = Identity.validate_session("streams:#{id}", stream, grant[:session])
      ticket && ticket[:step] == 'active'
    end
  rescue StandardError => e
    warn "Stream authorization failed (#{e.class})"
    false
  end

  # Store a per-tab verifier. A closed tab cannot extend another tab's grant.
  def touch(resource, ip, token, action, session:)
    raise ArgumentError, 'Invalid lease' unless token.to_s.match?(/\A[a-f0-9]{64}\z/)
    key = {token: Identity.digest(token), stream:resource['id'], ip:ip, session:session}
    now = Time.now.to_i
    expiry = now + resource.fetch('timeout',30)
    leases = Store.db[:leases]
    case action
    when 'start'
      leases.insert(key.merge(expires:expiry))
      Store.stream_access_changed
    when 'stop'
      Store.stream_access_changed if leases.where(key).delete.positive?
    when 'pulse'
      changed = leases.where(key).where { expires > now }.update(expires:expiry)
      raise ArgumentError, 'Authorization expired' if changed.zero?
    else raise ArgumentError, 'Invalid lease action'
    end
  end
end
