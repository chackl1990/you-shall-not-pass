require_relative 'management'

module Gate
  extend self
  CONNECTION_MODES = {'restricted'=>'Restricted · 60-second connection window',
                      'unrestricted'=>'Unrestricted (Insecure) · IP-wide access'}.freeze
  WINDOW = 60
  WINDOW_COLUMNS = {'tcp'=>:tcp_until, 'udp'=>:udp_until}.freeze

  def connection_mode(resource)
    resource.fetch('connection_mode', 'unrestricted')
  end

  def monotonic
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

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
      String :generation
      Float :tcp_until
      Float :udp_until
      index %i[stream ip]
    end
    # Additive migration; existing releases can still read the lease table.
    # Startup already clears all volatile grants.
    missing = %i[generation tcp_until udp_until] - Store.db[:leases].columns
    unless missing.empty?
      Store.db.alter_table(:leases) do
        missing.each { |column| add_column column, column == :generation ? String : Float }
      end
    end
  end

  # Route and authentication changes require fresh browser grants. Network
  # rules are checked on each authorization, including network-only grants.
  def grants_changed?(old, record)
    fields = %w[login auth_domain timeout totp_keys user_list_ids]
    StreamControl.route(old) != StreamControl.route(record) || old.values_at(*fields) != record.values_at(*fields) ||
      connection_mode(old) != connection_mode(record)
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
    !!stream_permission(id, ip)
  end

  # A non-nil protocol identifies a NEW flow, not an existing-flow
  # recheck. The generation binds admitted flows to the live browser cohort
  # so a new grant cannot revive sockets admitted by an expired grant.
  def stream_permission(id, ip, protocol = nil)
    stream, settings = Store.service_policy('streams', id)
    return false unless stream && stream['enabled']
    return false if protocol && (!WINDOW_COLUMNS.key?(protocol) || !stream[protocol])
    decision = Access.check(stream, ip, scope: "streams:#{id}", settings: settings)
    return false unless %i[allow login].include?(decision)
    return decision == :allow unless Proxy.login?(stream)
    mode = connection_mode(stream)
    return false unless CONNECTION_MODES.key?(mode)
    time = Time.now.to_i
    stream = stream_context(stream, ip, decision)
    live = Store.db[:leases].where(stream: id, ip: ip).where { expires > time }
    grant = live.find do |candidate|
      next false unless candidate[:generation]
      ticket = Identity.validate_session("streams:#{id}", stream, candidate[:session])
      ticket && ticket[:step] == 'active'
    end
    return false unless grant
    if protocol && mode == 'restricted'
      column = WINDOW_COLUMNS.fetch(protocol)
      stamp = monotonic
      return false if grant[column] && stamp >= grant[column]
      if grant[column].nil?
        # Serialized with browser start/stop by the admission transaction.
        live.where(generation: grant[:generation]).update(column=>stamp + WINDOW)
      end
    end
    grant[:generation]
  rescue StandardError => e
    warn "Stream authorization failed (#{e.class})"
    false
  end

  def connection_status(resource, ip, grant)
    stamp = monotonic
    mode = connection_mode(resource)
    windows = WINDOW_COLUMNS.filter_map do |protocol, column|
      next unless resource[protocol]
      remaining = grant[column] && [(grant[column] - stamp).ceil, 0].max
      [protocol, mode == 'unrestricted' ? 'unlimited' : remaining]
    end.to_h
    connections = Store.stream_control.connections(resource['id'], ip, grant[:generation]).map do |flow|
      {protocol:flow[:protocol], port:flow[:port], duration:[(stamp - flow[:opened]).floor, 0].max}
    end
    {active:true, mode:mode, windows:windows, connections:connections}
  end

  # Store a per-tab verifier. A closed tab cannot extend another tab's grant.
  def touch(resource, ip, token, action, session:)
    raise ArgumentError, 'Invalid lease' unless token.to_s.match?(/\A[a-f0-9]{64}\z/)
    key = {token: Identity.digest(token), stream:resource['id'], ip:ip, session:session}
    now = Time.now.to_i
    expiry = now + resource.fetch('timeout',30)
    leases = Store.db[:leases]
    grant = case action
            when 'start'
              Store.db.transaction(mode: :immediate) do
                # A second live tab shares the same window and cannot reopen it.
                cohort = leases.where(stream:resource['id'], ip:ip).where { expires > now }
                               .exclude(generation:nil).select(:generation, :tcp_until, :udp_until).limit(1).all.first
                cohort ||= {generation:SecureRandom.hex(16), tcp_until:nil, udp_until:nil}
                leases.insert(key.merge(cohort, expires:expiry))
                Store.stream_access_changed
                cohort
              end
            when 'renew'
              raise ArgumentError, 'Restricted mode required' unless connection_mode(resource) == 'restricted'
              Store.db.transaction(mode: :immediate) do
                # Explicit user action on a valid tab, not a heartbeat.
                # All live tabs of the cohort share the new absolute deadline.
                current = leases.where(key).where { expires > now }.returning(:generation).update(expires:expiry).first
                if current && current[:generation]
                  deadline = monotonic + WINDOW
                  windows = WINDOW_COLUMNS.to_h { |protocol, column| [column, resource[protocol] ? deadline : nil] }
                  leases.where(stream:resource['id'], ip:ip, generation:current[:generation])
                        .where { expires > now }.update(windows)
                  Store.stream_access_changed
                  current.merge(windows)
                end
              end
            when 'stop'
              Store.stream_access_changed if leases.where(key).delete.positive?
              nil
            when 'pulse'
              # The existing heartbeat write also returns window state.
              leases.where(key).where { expires > now }.returning(:generation, :tcp_until, :udp_until)
                    .update(expires:expiry).first
            else raise ArgumentError, 'Invalid lease action'
            end
    return {active:false} if action == 'stop'
    raise ArgumentError, 'Authorization expired' unless grant && grant[:generation]
    connection_status(resource, ip, grant)
  end
end
