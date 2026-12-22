# frozen_string_literal: true

require 'tmpdir'
require_relative 'store'

module RamEvents
  extend self
  CAPACITY = 2048
  OFF = /(?:\A|(?<=[;{}]))[ \t\r\n]*access_log\s+off\s*;/i

  def normalize(row)
    [row, *Array(row['locations'])].each do |section|
      next unless section.is_a?(Hash)
      key = section.key?('advanced_http') ? 'advanced_http' : 'advanced'
      next unless section[key].is_a?(String)
      section[key] = section[key].lines.map do |line|
        content, comment = line.split(/(?=#)/, 2)
        next line unless content
        content.gsub(OFF) { row['access_log'] = false; '' } + comment.to_s
      end.join
    end
    row
  end

  def directives(text)
    clean = normalize('advanced'=>text)['advanced'].to_s
    if clean.lines.any? { |line| line.split('#',2).first.to_s.match?(/\baccess_log\b/i) }
      raise ArgumentError, 'Use the access log switch instead of an access_log directive'
    end
    clean
  end

  def start
    if ENV['YSNP_CONTAINER']
      memory = File.foreach('/proc/self/mountinfo').any? do |line|
        line.split(' ',6)[4] == '/tmp' && line.include?(' - tmpfs ')
      end
      abort 'Mount /tmp as tmpfs before starting the container' unless memory
    end
    @root = Dir.mktmpdir('ysnp-', ENV['YSNP_CONTAINER'] ? '/tmp' : Dir.tmpdir)
    at_exit { FileUtils.remove_entry_secure(@root) if File.directory?(@root) }
    %w[settings hosts].each do |kind|
      Store.all(kind).each do |row|
        before = JSON.generate(row)
        normalize(row)
        Store.save(kind,row) if before != JSON.generate(row)
      end
    end
  end

  def reset
    @last_misdirected = nil
    @ring = Array.new(CAPACITY)
    @guard = Mutex.new
    @history = Mutex.new
    @index = 0
    @hourly = {}
    @opened = Time.now.to_i
    @logging = true
  end

  attr_reader :root
  def active? = !!@root
  def global? = @logging != false
  def logging=(value)
    @logging = value
  end

  def push(row)
    return unless @ring && global?
    @guard.synchronize do
      @ring[@index] = row
      @index = (@index + 1) % CAPACITY
    end
  end

  def recent
    @guard.synchronize { @ring.rotate(@index).reverse.compact }
  end

  def record(row, at)
    scope = row['scope']
    if scope == 'admin' && row['status'] == 421 && (!@last_misdirected || at >= @last_misdirected + 60)
      @last_misdirected = at
      warn 'NGINX: management HTTP 421. Use the configured management hostname or check bin/recover status offline.'
    end
    return unless Logbook::SCOPE.match?(scope.to_s)
    if row['ip'].to_s.match?(/\A[0-9a-fA-F.:]{2,45}\z/)
      method = row['method']
      push('at'=>at, 'scope'=>scope, 'status'=>row['status'], 'bytes'=>row['bytes'],
           'ip'=>row['ip'], 'method'=>Logbook::METHODS.include?(method) ? method : 'OTHER')
    end
    return unless scope.start_with?('hosts:', 'streams:')
    hour = at / 3600 * 3600
    @history.synchronize do
      key = [hour, scope]
      next if @hourly.size >= 8192 && !@hourly.key?(key)
      totals = @hourly[key] ||= Logbook.bucket(hour,scope)
      totals[:requests] += 1
      totals[:bytes] += row['bytes']
      totals[:client_errors] += 1 if row['status'].between?(400,499)
      totals[:server_errors] += 1 if row['status'] >= 500
    end
  end

  def flush
    @history.synchronize do
      return if @hourly.empty?
      Store.db.transaction(mode: :immediate) do
        @hourly.each_value do |totals|
          update = Logbook::STATS.to_h { |key| [key, Sequel[key] + totals[key]] }
          Store.db[:http_hours].insert_conflict(target: %i[at scope], update: update).insert(totals)
        end
      end
      @hourly.clear
    end
  end

  # Readers keep their descriptor until the old worker has finished writing.
  def rotate(pid, now)
    path = Logbook.active
    n = File.size?(path)
    return unless n && (n >= 2_097_152 || now - @opened >= 60)
    old = path + '.old'
    File.rename(path, old)
    begin
      Process.kill('USR1', pid)
      File.unlink(old)
      @opened = now
    rescue SystemCallError
      File.rename(old,path) unless File.exist?(path)
      raise
    end
  end
end
