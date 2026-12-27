# frozen_string_literal: true

require_relative 'ipdeny'
autoload :CSV, 'csv'
require 'digest'
require 'json'
require 'ipaddr'
autoload :CountryDatabase, File.expand_path('country_database', __dir__)
require 'net/http'
require 'openssl'
require 'resolv'
require 'tempfile'
require 'timeout'
require 'uri'
require 'zlib'

# Downloaded snapshots are separate from editable configuration. An edit that
# changes a feed's source or parser must never inherit the old addresses.
module Feeds
  extend self
  MAX = 8 * 1024 * 1024
  COUNTRY_URL = 'https://download.db-ip.com/free/dbip-country-lite-{YYYY-MM}.mmdb.gz'
  CF = %w[https://www.cloudflare.com/ips-v4 https://www.cloudflare.com/ips-v6].freeze
  PRIVATE = %w[
    0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
    192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15
    198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 2001::/23 2001:db8::/32 2002::/16
  ].map { |s| IPAddr.new(s) }.freeze

  def setup
    close_country_reader
    @scheduled_lists = nil
    @cache = {}
    @ipdeny = nil
    @guard = Mutex.new
    Store.db.create_table?(:access_sources) do
      String :key, primary_key: true
      String :entries, null: false, default: '[]'
      String :status
      String :version
      Integer :updated_at
      Integer :refresh_at, default: 0
      Integer :expires_at, default: 0
      Integer :added, default: 0
      Integer :removed, default: 0
      Integer :count, default: 0
    end
    # Reuse the query plans, never a DNS answer or a decision. Fully consume
    # each SQLite cursor to avoid retaining an old transaction snapshot.
    sources = Store.db[:access_sources].where(key: :$key)
    @versions = sources.select(:version, :expires_at).prepare(:select, :feed_version)
    @answers = sources.select(:entries, :expires_at).prepare(:select, :dns_answer)
    @due = sources.select(:refresh_at).prepare(:select, :feed_due)
  end

  def catalog
    JSON.parse(File.read(File.expand_path('../catalog/feeds.json', __dir__)))
  end

  def validate!(list)
    url(list['url'])
    raise ArgumentError, 'Interval must be 300–604800 seconds' unless Integer(list.fetch('interval', 21_600)).between?(300, 604_800)
    raise ArgumentError, 'Unknown feed format' unless %w[plain csv json ndjson].include?(list.fetch('format', 'plain'))
    if list['format'] == 'csv' && !list['column'].to_s.match?(/\A\d{0,3}\z/)
      raise ArgumentError, 'Expected CSV column index'
    end
  end

  def url(raw)
    uri = URI.parse(raw.to_s)
    raise ArgumentError unless uri.is_a?(URI::HTTPS) && uri.hostname && uri.port == 443 && !uri.userinfo && !uri.fragment
    uri
  rescue URI::Error, ArgumentError
    raise ArgumentError, 'Expected HTTPS URL on port 443 without credentials or fragment'
  end

  def public_ip?(ip)
    ip = ip.native if ip.ipv4_mapped?
    (ip.ipv4? || IPAddr.new('2000::/3').include?(ip)) && PRIVATE.none? { |net| net.include?(ip) }
  end

  # Resolve once, refuse all private destinations and pin the approved address.
  # Keep the hostname for TLS verification. No proxy environment or redirects.
  def download(raw, limit: MAX)
    uri = url(raw)
    Timeout.timeout(25) do
      addresses = Addrinfo.getaddrinfo(uri.hostname, 443, nil, :STREAM).map { |a| Access.address(a.ip_address) }
      raise ArgumentError, 'Public destination required' unless addresses.any? && addresses.all? { |a| public_ip?(a) }
      http = Net::HTTP.new(uri.hostname, 443, nil)
      http.ipaddr = addresses.first.to_s
      http.use_ssl = true
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER
      http.open_timeout = 5
      http.read_timeout = 10
      http.max_retries = 0
      request = Net::HTTP::Get.new(uri.request_uri, 'Accept-Encoding' => 'identity')
      data = String.new(encoding: Encoding::BINARY)
      http.request(request) do |response|
        raise IOError, "Response #{response.code}" unless response.code == '200'
        response.read_body do |chunk|
          raise IOError, 'Download too large' if data.bytesize + chunk.bytesize > limit
          data << chunk
        end
      end
      if data.start_with?("\x1f\x8b".b)
        require 'stringio'
        data = Zlib::GzipReader.wrap(StringIO.new(data)) { |gz| gz.read(limit + 1) }
        raise IOError, 'Expanded download too large' if data.bytesize > limit
      end
      data
    end
  end

  def parse(raw, list)
    column = list['column'].to_s
    text = raw.dup.force_encoding('UTF-8')
    raise ArgumentError, 'Invalid text' unless text.valid_encoding?
    rows = case list.fetch('format', 'plain')
           when 'plain' then text.each_line.map { |s| s.sub(/[#;].*/, '').strip }.reject(&:empty?)
           when 'csv' then CSV.parse(text, skip_blanks: true).map { |row| row.fetch(column.to_i) }
           when 'json'
             json = JSON.parse(text)
             json = json.fetch(column) if json.is_a?(Hash)
             raise ArgumentError, 'Expected an array' unless json.is_a?(Array)
             json.map { |item| item.is_a?(Hash) ? item.fetch(column) : item }
           when 'ndjson'
             text.each_line.filter_map do |line|
               next if line.strip.empty?
               row = JSON.parse(line)
               next if row.is_a?(Hash) && row.key?('copyright') && !row.key?(column)
               row.fetch(column)
             end
           else raise ArgumentError, 'Unknown feed format'
           end
    raise ArgumentError, 'Expected 1–250000 records' unless rows.length.between?(1, 250_000)
    rows.map do |value|
      raise ArgumentError, 'Expected IP string' unless value.is_a?(String)
      value = value.strip
      Access.range(value)
      value
    end.uniq.sort
  end

  def source(key)
    Store.db[:access_sources].where(key: key)
  end

  def key_for(list)
    "feed:#{list.fetch('id')}:" + Digest::SHA256.hexdigest(JSON.generate(list.values_at('url', 'format', 'column')))
  end

  def status(list)
    row = source(key_for(list)).select(:status, :count, :updated_at, :added, :removed).first
    row ? row.transform_keys(&:to_s) : { 'status' => 'Pending', 'count' => 0 }
  end

  def update(key, entries, ttl, grace: 0)
    old = JSON.parse(source(key).get(:entries) || '[]')
    now = Time.now.to_i
    encoded = JSON.generate(entries)
    fields = { status: 'OK', count: entries.length, added: (entries - old).size, removed: (old - entries).size,
               updated_at: now, refresh_at: now + ttl, expires_at: now + ttl + grace,
               entries: encoded, version: Digest::SHA256.hexdigest(encoded) }
    Store.db[:access_sources].insert_conflict(target: :key, update: fields).insert(fields.merge(key: key))
    Store.stream_access_changed if key == 'geoip' || old != entries
    true
  end

  def failed(key, error, retry_in: 60)
    # Never include URIs with secrets, credentials or response bodies in status.
    fields = { status: "Failed (#{error.class})", refresh_at: Time.now.to_i + retry_in }
    Store.db[:access_sources].insert_conflict(target: :key, update: fields).insert(fields.merge(key: key))
    false
  end

  def refresh(list)
    key = key_for(list)
    validate!(list)
    update(key, parse(download(list['url']), list), Integer(list.fetch('interval', 21_600)))
  rescue StandardError => e
    failed(key, e)
  end

  def ranges(list)
    index(key_for(list))
  end

  def index(key)
    row = @versions.call(key:key.encode(Encoding::UTF_8)).first
    raise Access::Unavailable unless row && row[:version]
    raise Access::Unavailable if key == 'cloudflare' && row[:expires_at] < Time.now.to_i
    cached = @guard.synchronize { @cache[key] }
    return cached.last if cached && cached.first == row[:version]
    # Do not acquire a connection while holding the cache mutex. The snapshot
    # can change between the metadata check and reading its (large) contents.
    row = source(key).select(:version, :entries).first
    raise Access::Unavailable unless row && row[:version]
    ranges = Access::Ranges.new(JSON.parse(row[:entries]))
    @guard.synchronize do
      @cache.delete(@cache.keys.first) if @cache.size >= 128
      @cache[key] = [row[:version], ranges]
      ranges
    end
  end

  def cloudflare?(ip)
    index('cloudflare').include?(ip)
  rescue Access::Unavailable
    false
  end

  def refresh_cloudflare
    update('cloudflare', CF.flat_map { |url| parse(download(url), {}) }, 21_600, grace: 86_400)
  rescue StandardError => e
    failed('cloudflare', e)
  end

  def dns(name)
    row = @answers.call(key:"dns:#{name.downcase}".encode(Encoding::UTF_8)).first
    return [] unless row && row[:expires_at] > Time.now.to_i
    JSON.parse(row[:entries])
  end

  def resolve(name)
    key = "dns:#{name.downcase}"
    records = Resolv::DNS.open do |resolver|
      resolver.timeouts = [2, 3]
      [Resolv::DNS::Resource::IN::A, Resolv::DNS::Resource::IN::AAAA].flat_map do |type|
        resolver.getresources("#{name}.", type)
      end
    end
    raise Resolv::ResolvError, 'Empty answer' if records.empty?
    ttl = [records.map(&:ttl).min, 60].max
    update(key, records.map { |r| Access.address(r.address.to_s).to_s }.uniq, ttl,
           grace: Integer(Store.settings.fetch('dns_grace', 300)))
  rescue StandardError => e
    failed(key, e)
  end

  def mmdb
    File.join(Store.data, 'country.mmdb')
  end

  def ipdeny_path = File.join(Store.data, 'country.ipdeny')
  def country_path = File.file?(ipdeny_path) ? ipdeny_path : mmdb

  def ipdeny_index(stat)
    version = [stat.dev, stat.ino, stat.mtime]
    cached = @ipdeny
    return cached.last if cached && cached.first == version
    raise ArgumentError unless stat.file? && stat.size <= IPdeny::MAX * 2
    index = IPdeny.new(File.binread(ipdeny_path))
    @ipdeny = [version, index].freeze
    index
  end

  # Unlike monitoring's periodic GeoIP refresh, policy checks must notice
  # replacement immediately. Hold the lock through get so a concurrent
  # switch cannot close a reader that is still in use.
  COUNTRY_LOCK = Mutex.new
  def close_country_reader
    COUNTRY_LOCK.synchronize do
      @country_reader&.close
      @country_reader = @country_version = nil
    end
  end
  private :close_country_reader

  def country(ip)
    if File.file?(ipdeny_path)
      address = ip.is_a?(IPAddr) ? ip : Access.address(ip)
      return ipdeny_index(File.stat(ipdeny_path)).lookup(address)
    end
    COUNTRY_LOCK.synchronize do
      path = mmdb
      stat = File.stat(path)
      version = [stat.dev, stat.ino, stat.size, stat.mtime, stat.ctime]
      if @country_version != version
        reader = CountryDatabase.new(path)
        @country_reader&.close
        @country_reader = reader
        @country_version = version
      end
      @country_reader.lookup(ip).first
    end
  rescue StandardError
    raise Access::Unavailable
  end

  def country_url(template, now = Time.now.utc)
    template.gsub('{YYYY-MM}', now.strftime('%Y-%m'))
  end

  def country_source(settings)
    return settings['geoip_source'] if settings.key?('geoip_source')
    url = settings['geoip_url'].to_s
    return 'ipdeny' if url == COUNTRY_URL
    return 'mmdb' unless url.empty?
    return 'paused' if settings['geoip_disabled'] || (File.exist?(mmdb) && !File.exist?(ipdeny_path))
    'ipdeny'
  end

  def refresh_ipdeny
    inputs = IPdeny::URLS.map.with_index do |url, i|
      sleep 0.5 if i.positive?
      download(url, limit: IPdeny::MAX)
    end
    version = 'ipdeny:' + inputs.map { |tar| Digest::SHA256.hexdigest(tar) }.join
    unchanged = source('geoip').get(:version) == version && File.file?(ipdeny_path)
    if unchanged
      begin
        ipdeny_index(File.stat(ipdeny_path))
      rescue ArgumentError, IOError, SystemCallError
        unchanged = false
      end
    end
    return publish_ipdeny(version) if unchanged
    bytes = IPdeny.encode(IPdeny.compile(inputs.shift, 4), IPdeny.compile(inputs.shift, 16))
    index = IPdeny.new(bytes)
    Tempfile.create('ipdeny', Store.data) do |file|
      file.binmode
      file.write(bytes)
      file.flush
      publish_ipdeny(version) do
        File.rename(file.path, ipdeny_path)
        close_country_reader
        stat = file.stat
        @ipdeny = [[stat.dev, stat.ino, stat.mtime], index].freeze
      end
    end
  rescue StandardError => e
    failed('geoip', e, retry_in: IPdeny::INTERVAL) if country_source(Store.settings) == 'ipdeny'
    false
  end

  def publish_ipdeny(version)
    Store.db.transaction(mode: :immediate) do
      next false unless country_source(Store.settings) == 'ipdeny'
      yield if block_given?
      update('geoip', [], IPdeny::INTERVAL)
      source('geoip').update(version: version)
      true
    end
  end
  private :publish_ipdeny

  def refresh_geoip(template)
    now = Time.now.utc
    monthly = template.include?('{YYYY-MM}')
    bytes = download(country_url(template, now), limit: 64 * 1024 * 1024)
    Tempfile.create('geoip', Store.data) do |file|
      file.binmode
      file.write(bytes)
      file.flush
      reader = CountryDatabase.new(file.path)
      begin
        raise ArgumentError, 'Country database required' unless reader.database_type.match?(/country|city/i)
      ensure
        reader.close
      end
      Store.db.transaction(mode: :immediate) do
        settings = Store.settings
        next false unless country_source(settings) == 'mmdb' && settings['geoip_url'] == template
        File.rename(file.path, mmdb)
        File.unlink(ipdeny_path) if File.file?(ipdeny_path)
        @ipdeny = nil
        ttl = 86_400
        if monthly
          following = Time.utc(now.year, now.month, 1) + 32 * 86_400
          ttl = [Time.utc(following.year, following.month, 1).to_i - Time.now.to_i, 60].max
        end
        update('geoip', [], ttl)
        source('geoip').update(version: 'db-ip') if template.start_with?('https://download.db-ip.com/')
        true
      end
    end
  rescue StandardError => e
    failed('geoip', e, retry_in: monthly ? 21_600 : 3600) if country_source(Store.settings) == 'mmdb' && Store.settings['geoip_url'] == template
    false
  end

  def due?(key)
    @due.call(key:key.encode(Encoding::UTF_8)).first&.fetch(:refresh_at).to_i <= Time.now.to_i
  end

  # The scheduler only needs DNS names and external feed keys. Rebuild
  # those inputs on list edits, without retaining large IP lists or URLs.
  # Locks, trusted proxies, deadlines and DNS answers remain live.
  def scheduled_lists
    revision = Store.list_revision
    cache = @scheduled_lists
    transaction = Store.db.in_transaction?
    return cache.last if !transaction && cache && cache.first.equal?(revision)

    names = []
    feeds = {}
    Store.db[:records].where(kind:'lists').order(:id)
      .where(Sequel.function(:json_extract, :payload, '$.type') => %w[dns mixed feed])
      .select(:payload).each do |row|
      list = JSON.parse(row[:payload])
      next if list['enabled'] == false
      if list['type'] == 'feed'
        feeds[list.fetch('id')] = key_for(list)
      else
        Array(list['entries']).each { |name| names << name.downcase if Access.dns?(name) }
      end
    end
    result = [names.uniq.freeze, feeds.freeze]
    @scheduled_lists = [revision, result] unless transaction
    result
  end
  private :scheduled_lists

  def tick
    names, feeds = scheduled_lists
    settings = Store.settings
    rules = Store.all('locks').map { |l| l['rule'] }.concat(Array(settings['trusted_proxies']))
    names.union(rules.select { |s| Access.dns?(s) }.map(&:downcase)).each do |name|
      resolve(name) if due?("dns:#{name}")
    end
    if due?('cloudflare')
      needed = Access.global_filter?(settings) || Store.db[:records].where(kind:%w[hosts streams])
        .where(Sequel.lit("json_type(payload, '$.cloudflare_only') NOT IN ('false', 'null')")).get(:id)
      refresh_cloudflare if needed
    end
    feeds.each do |id, key|
      next unless due?(key)
      list = Store.get('lists', id)
      refresh(list) if list && list['enabled'] != false && list['type'] == 'feed' && key_for(list) == key
    end
    case country_source(settings)
    when 'ipdeny'
      geo = source('geoip').first
      refresh_ipdeny if !geo || geo[:refresh_at].to_i <= Time.now.to_i || geo[:refresh_at].to_i > Time.now.to_i + IPdeny::INTERVAL
    when 'mmdb'
      refresh_geoip(settings['geoip_url']) if due?('geoip')
    end
  end
end
