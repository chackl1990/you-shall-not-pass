# frozen_string_literal: true

require 'fileutils'
require_relative 'logbook'
require_relative 'certificate_activity'

module Certificates
  # Coalesce wakeups even when a certificate is currently being issued.
  WAKE = SizedQueue.new(1)

  CHECK_INTERVAL = 3600
  MANUAL_CHECK = SizedQueue.new(1)

  def request_check
    MANUAL_CHECK.push(true, true)
    certificate_event(nil, 'Manual certificate check queued.')
    wake_worker
  rescue ThreadError
    # A pending check already covers this request.
  end

  # Persist only the scheduled pass, independent of ACME log rotation.
  # Convert elapsed wall time once on startup, then use the monotonic clock.
  def schedule_marker = File.join(Store.data, 'run', 'certificate-check')

  def remaining_interval
    elapsed = Time.now - File.mtime(schedule_marker)
    elapsed.between?(0, CHECK_INTERVAL) ? CHECK_INTERVAL - elapsed : 0
  rescue Errno::ENOENT
    0
  end
  private :schedule_marker, :remaining_interval

  def run_worker(now: Process.clock_gettime(Process::CLOCK_MONOTONIC))
    CertificateActivity.work do
      changed = run_pass(now)
      yield if changed && block_given?
      changed
    end
  end

  def run_pass(now)
    manual = !MANUAL_CHECK.empty?
    @next_check ||= now + remaining_interval
    scheduled = now >= @next_check
    reason = manual ? 'Manual' : 'Scheduled' if manual || scheduled
    completed = false
    changed = tick(check: !!reason, reason: reason) do |retry_at|
      @retry_at = retry_at
      completed = true
    end
    if completed
      MANUAL_CHECK.clear if manual
      if scheduled
        @next_check = now + CHECK_INTERVAL
        begin
          FileUtils.touch(schedule_marker)
        rescue SystemCallError => e
          Logbook.management "Could not save the certificate check time (#{e.class}). A restart may repeat the check."
        end
      end
      @retry_worker = nil
    else
      @retry_worker = now + 5 # Revocation owns the renewal lock.
    end
    changed
  rescue StandardError
    @retry_worker = now + 300
    certificate_event(nil, "#{reason || 'Pending'} certificate check failed. Retrying in five minutes.")
    raise
  end

  private :run_pass

  def wait_for_work
    now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    delay = (@retry_worker || @next_check || now + CHECK_INTERVAL) - now
    # Pending orders retain their backoff without polling the certificate store.
    delay = [delay, @retry_at - Time.now.to_i].min if @retry_at && !@retry_worker
    WAKE.pop(timeout: [delay, 1].max)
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

  DNS_LOCK = Mutex.new
  DNS_CHANGED = ConditionVariable.new

  def change_timeout(id, value)
    raise ArgumentError, 'DNS timeout must be 0–900 seconds' unless /\A\d{1,3}\z/.match?(value.to_s) && value.to_i <= 900
    Store.db.transaction(mode: :immediate) do
      row = Store.get('certificates', id)
      raise ArgumentError, 'Expected a DNS certificate' unless row && row['type'] == 'acme' && !row['dns_provider'].to_s.empty?
      Store.save('certificates', row.merge('propagation'=>value.to_i))
    end
    DNS_LOCK.synchronize { DNS_CHANGED.broadcast }
  end

  def display_status(row)
    return 'Queued' if row['deferred']
    return 'Waiting for DNS Timeout' if DNS_LOCK.synchronize { @waiting_id && @waiting_id == row['id'] }
    return 'Validating' if @active_order_id == row['id'] && row['id']
    row['status']
  end

  # Cache just the badge fields per committed certificate revision. Validation
  # and DNS waits can change without writes, so resolve them on each request.
  def statuses
    revision = Store.certificate_revision
    cache = @status_rows
    transaction = Store.db.in_transaction?
    if transaction || !cache || !cache.first.equal?(revision)
      rows = Store.all('certificates').map { |row| row.slice('id', 'status', 'deferred') }
      cache = [revision, rows]
      @status_rows = cache unless transaction
    end
    cache.last.to_h { |row| [row['id'], display_status(row)] }
  end

  def ordering? = !!@active_order_id
  def resume_worker = wake_worker

  def request_log
    AccessArchive.current('acme', {'admin'=>true}).last(100).reverse.map do |_, line|
      stamp, message = line.chomp.split('  ', 2)
      {'at'=>Time.iso8601(stamp).to_i, 'message'=>message}
    end
  end

  private

  def wait_for_dns(row, fallback)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    DNS_LOCK.synchronize do
      @waiting_id = row['id']
      loop do
        current = Store.get('certificates', row['id'])
        seconds = current&.fetch('propagation', fallback) || fallback
        left = started + seconds - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        break unless left.positive?
        DNS_CHANGED.wait(DNS_LOCK, left)
      end
    ensure
      @waiting_id = nil
    end
  end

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
    certificate_event(row['id'], summary)
  end

  def certificate_event(id, summary)
    text = id ? "Certificate ID #{id} · #{summary}" : summary
    LogFiles.write('acme', text)
    puts text
  rescue Sequel::DatabaseError, IOError
    warn 'Certificate event logging unavailable'
  end
end
