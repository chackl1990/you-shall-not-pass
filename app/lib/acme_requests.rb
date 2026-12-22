# frozen_string_literal: true

require_relative 'logbook'

module Certificates
  # Coalesce wakeups even when a certificate is currently being issued.
  WAKE = SizedQueue.new(1)

  def wait_for_work
    WAKE.pop(timeout: 60)
  end

  def requests_enabled?
    Store.settings['acme_enabled'] == true
  end

  def set_requests(enabled)
    raise ArgumentError unless [true, false].include?(enabled)
    Store.db.transaction(mode: :immediate) do
      Store.save('settings', Store.settings.merge('acme_enabled' => enabled))
      unless enabled
        Store.all('certificates').each do |row|
          defer_request(row) if row['id'] != @active_order_id && due_acme?(row)
        end
      end
    end
    wake_worker if enabled
  end

  def request_log
    Store.recent('certificate_events', 100)
  end

  private

  def wake_worker
    WAKE.push(true, true)
  rescue ThreadError
    # Another wakeup is already pending.
  end

  def due_acme?(row)
    row['type'] == 'acme' && !INACTIVE.include?(row['status']) &&
      (row['status'] != 'ready' || row['renew_at'].to_i <= Time.now.to_i)
  end

  def queue_request(row)
    Store.db.transaction(mode: :immediate) do
      record = Store.save('certificates', row.reject { |key, _| key == 'deferred' })
      if record['type'] == 'acme' && !requests_enabled?
        defer_request(record)
      else
        record
      end
    end
  end

  def defer_request(row)
    return row if row['deferred']
    saved = Store.save('certificates', row.merge('deferred' => true))
    request_event(saved, "Request skipped because Let's Encrypt requests are switched off. Queued for later.")
    saved
  end

  # Re-read the switch and record together immediately before each order.
  # Never hold the database lock during a network operation.
  def start_request(row)
    Store.db.transaction(mode: :immediate) do
      current = Store.get('certificates', row['id'])
      next unless current && current['generation'] == row['generation'] && due_acme?(current)
      unless requests_enabled?
        defer_request(current)
        next
      end
      next if !current['deferred'] && current['next_attempt'].to_i > Time.now.to_i
      if current.delete('deferred')
        current['next_attempt'] = 0
        Store.save('certificates', current)
      end
      request_event(current, 'Starting certificate order.')
      @active_order_id = current['id']
      current
    end
  end

  # Only validated local metadata and fixed messages. No API payloads or TXT values.
  def request_event(row, message)
    provider = row['dns_provider'].to_s
    method = provider.empty? ? 'HTTP-01' : "DNS-01 · #{provider}"
    target = row['staging'] ? 'staging' : 'production'
    summary = "#{method} · #{target} · #{row.fetch('domains').join(', ')} · #{message}"
    Store.db.transaction(mode: :immediate) do
      Store.save('certificate_events', 'at' => Time.now.to_i, 'certificate_id' => row['id'], 'message' => summary)
      events = Store.db[:records].where(kind: 'certificate_events')
      cutoff = events.reverse_order(:id).limit(1, 100).get(:id)
      events.where { id <= cutoff }.delete if cutoff
    end
    Logbook.event('ruby_management', "Certificate ##{row['id']} · #{summary}")
    puts "Certificate ##{row['id']} · #{summary}"
  rescue Sequel::DatabaseError, IOError
    warn 'Certificate event logging unavailable'
  end
end
