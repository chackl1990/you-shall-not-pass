require_relative 'management'

module Gate
  extend self
  def setup
    Store.db.create_table?(:leases) do
      String :token, primary_key: true
      Integer :stream
      String :ip
      Integer :expires
      index %i[stream ip]
    end
  end

  def clear_leases(id)
    Store.db[:leases].where(stream: Integer(id)).delete
  end

  def stream_allowed?(id, ip)
    stream = Store.get('streams', id)
    return false unless stream && stream['enabled']
    case Access.check(stream, ip, scope: "streams:#{id}")
    when :allow then true
    when :login
      now = Time.now.to_i
      Store.db[:leases].where(stream: id, ip: ip).where { expires > now }.any?
    else false
    end
  rescue StandardError => e
    warn "Stream authorization failed (#{e.class})"
    false
  end

  # Store a per-tab verifier. A closed tab cannot extend another tab's grant.
  def touch(resource, ip, token, action)
    raise ArgumentError, 'Invalid lease' unless token.to_s.match?(/\A[a-f0-9]{64}\z/)
    key = {token: Identity.digest(token), stream:resource['id'], ip:ip}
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
