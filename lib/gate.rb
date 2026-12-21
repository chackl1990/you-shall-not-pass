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

  def clear_leases(id)
    Store.db[:leases].where(stream: Integer(id)).delete
    Identity.identities.where(scope: "streams:#{id}").delete
  end

  # A network exception can satisfy the credential policy. It must not turn
  # an authenticated stream into an always-open port. Only the derived copy
  # used for this request can carry an IP-only session.
  def stream_context(stream, ip, decision)
    stream.merge('skip_otp'=>Access.skip_otp?(stream, ip),
                 'network_grant_ip'=>(ip if decision == :allow && Proxy.login?(stream)))
  end

  def stream_allowed?(id, ip)
    stream = Store.get('streams', id)
    return false unless stream && stream['enabled']
    decision = Access.check(stream, ip, scope: "streams:#{id}")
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
    when 'start' then leases.insert(key.merge(expires:expiry))
    when 'stop' then leases.where(key).delete
    when 'pulse'
      changed = leases.where(key).where { expires > now }.update(expires:expiry)
      raise ArgumentError, 'Authorization expired' if changed.zero?
    else raise ArgumentError, 'Invalid lease action'
    end
  end
end
