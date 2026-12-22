# frozen_string_literal: true

require_relative 'feeds'

# Aggregate direct peer countries only. No request headers, remote lookups
# or per-peer series. The same reader serves the error pipe and HTTP sampler.
class CountryCounters
  EVENTS = %i[tls_rejected unassigned_http host_4xx host_5xx].freeze
  EMPTY = EVENTS.to_h { |key| [key, 0] }.freeze
  LIMIT = 2048

  def initialize
    @guard = Mutex.new
    @rows = {}
    @labels = { 'ZZ' => '🌐 ZZ' }
    @cache = {}
    @check_database = true
  end

  def record(event, peer)
    @guard.synchronize do
      code = country(peer)
      counts = @rows[code] ||= EMPTY.dup
      counts[event] += 1
      @snapshot = @metrics = nil
    end
  end

  # The archive writer shares the bounded IP cache, without counting events.
  def access_label(peer)
    @guard.synchronize do
      code = country(peer)
      @labels[code] ||= begin
        flag = code.bytes.map { |byte| 0x1F1E6 + byte - 65 }.pack('U*')
        "#{flag} #{code}".freeze
      end
    end
  end

  def snapshot
    @guard.synchronize { @snapshot ||= @rows.transform_values { |row| row.dup.freeze }.freeze }
  end

  # Use the existing maintenance interval. Even the filesystem check is
  # deferred until the next event needing geolocation.
  def check_database
    @guard.synchronize { @check_database = true }
  end

  def metrics(rows)
    cached = @guard.synchronize { @metrics if @snapshot.equal?(rows) }
    return cached if cached
    name = 'youshallnotpass_country_events_total'
    text = +"# HELP #{name} Rejected TLS, unassigned HTTP and configured host errors by peer country.\n# TYPE #{name} counter\n"
    rows.each do |code, counts|
      counts.each do |event, count|
        text << %(#{name}{country="#{code}",event="#{event}"} #{count}\n)
      end
    end
    @guard.synchronize { @metrics = text.freeze if @snapshot.equal?(rows) }
    text
  end

  def close
    @guard.synchronize do
      @reader&.close
      @reader = @version = nil
      @check_database = true
      @cache.clear
    end
  end

  private

  def refresh
    @check_database = false
    path = Feeds.mmdb
    stat = File.stat(path) if File.file?(path)
    version = [stat.dev, stat.ino, stat.mtime] if stat
    return if @version == version
    @cache.clear
    previous = @reader
    @reader = @version = nil
    previous&.close
    return unless version
    # Keep small country databases in memory. Larger City databases stay file-backed.
    mode = stat.size <= 16 * 1024 * 1024 ? MaxMind::DB::MODE_MEMORY : MaxMind::DB::MODE_FILE
    @reader = MaxMind::DB.new(path, mode: mode)
    @version = version
  end

  def country(peer)
    return 'ZZ' unless peer.is_a?(String) && peer.bytesize.between?(2,45)
    refresh if @check_database
    return 'ZZ' unless @reader
    cached = @cache[peer]
    return cached if cached
    address = IPAddr.new(peer)
    address = address.native if address.ipv4_mapped?
    unless address.private? || address.loopback? || address.link_local?
      # Reuse a result across a subnet only if the database covers it in full.
      # Disjoint integer keys distinguish IPv4 /24 and IPv6 /64 from exact IP strings.
      prefix = address.ipv4? ? 24 : 64
      network = address.ipv4? ? address.to_i >> 8 : ~(address.to_i >> 64)
      code = @cache[network]
      unless code
        record, depth = @reader.get_with_prefix_length(address)
        code = record&.dig('country', 'iso_code')
        code = 'ZZ' unless code.is_a?(String) && /\A[A-Z]{2}\z/.match?(code)
        if depth <= prefix
          @cache.shift if @cache.size >= LIMIT
          @cache[network] = code.freeze
        end
      end
    end
    code ||= 'ZZ'
    @cache.shift if @cache.size >= LIMIT
    # Long IPv6 captures may otherwise keep an entire log buffer alive.
    peer = +''.b << peer if peer.bytesize > 20
    @cache[peer] = code.freeze
  rescue StandardError
    # Missing or corrupt geodata must never stop counting or affect access.
    'ZZ'
  end
end
