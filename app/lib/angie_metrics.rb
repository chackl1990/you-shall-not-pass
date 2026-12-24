# frozen_string_literal: true

require 'json'
require_relative 'nginx_status'

module AngieMetrics
  extend self
  REQUEST = "GET /native_http_status HTTP/1.0\r\nConnection: close\r\n\r\n"
  LIMIT = 1_048_576
  PROTOCOLS = %w[http https http2 http3].freeze
  INTEGER = 0..(2**63 - 1)
  ZONE = /\A(?:hosts|streams)_[1-9]\d{0,18}\z/
  CODE = /\A[1-5]\d{2}\z/

  def read
    body = NginxStatus.response(REQUEST, limit: LIMIT)
    parse(body, reuse: true) if body
  rescue StandardError
    nil
  end

  def parse(body, reuse: false)
    data = JSON.parse(body, max_nesting: 12)
    root = data
    data = root.fetch('http', root)
    zones = data.fetch('server_zones')
    metrics = data.fetch('metric_zones')
    metric = metrics.fetch('ysnp_protocol')
    if reuse && !root.equal?(data)
      # Compare only inputs to the exported fields. Never retain the entire
      # status document (timestamps, connections and unrelated API sections).
      inputs = [zones, metric, metrics['ysnp_totals'], metrics['ysnp_latency'], root.fetch('slabs')]
      last = @previous
      return last.last if last && last.first.eql?(inputs)
    end
    return unless zones.is_a?(Hash) && metric.is_a?(Hash) && metric['discarded'] == 0
    protocols = metric.fetch('metrics')
    return unless protocols.is_a?(Hash) && protocols.keys.all? { |key| PROTOCOLS.include?(key) }
    return unless protocols.values.all? { |value| counter?(value) }
    servers = {}
    zones.each do |name, row|
      next unless name == 'default_http' || ZONE.match?(name)
      next unless row.is_a?(Hash)
      requests = row['requests']
      responses = row['responses']
      bytes = row['data']
      return unless requests.is_a?(Hash) && responses.is_a?(Hash) && bytes.is_a?(Hash)
      return unless %w[total processing discarded].all? { |key| counter?(requests[key]) }
      return unless %w[received sent].all? { |key| counter?(bytes[key]) }
      # Angie may report an unknown status separately. Export only numeric
      # response codes; do not make a label out of arbitrary input.
      responses = responses.select { |code, _| CODE.match?(code) }
      return unless responses.values.all? { |value| counter?(value) }
      servers[name] = {requests: requests['total'], processing: requests['processing'],
                       discarded: requests['discarded'], received: bytes['received'],
                       sent: bytes['sent'], responses: responses}
    end
    extras = root.equal?(data) ? {} : extra(root, data, servers)
    return unless extras
    result = extras.merge(protocols: PROTOCOLS.to_h { |name| [name, protocols.fetch(name, 0)] }, servers: servers)
    @previous = [inputs, result] if inputs
    result
  rescue JSON::ParserError, KeyError, TypeError, NoMethodError, ArgumentError
    nil
  end

  TLS = %w[handshaked reuses failed timedout].freeze
  LIMITS = %w[0.001 0.005 0.01 0.025 0.05 0.1 0.25 0.5 1 2.5 5 10 30 60 inf].freeze
  def extra(root, data, servers)
    zones = data.fetch('metric_zones')
    totals = zones.fetch('ysnp_totals')
    latency = zones.fetch('ysnp_latency')
    return unless [totals, latency].all? { |z| z['discarded'] == 0 && z['metrics'].is_a?(Hash) }
    values = totals['metrics']
    traffic = {}
    tls = TLS.to_h { |key| [key, 0] }
    servers.each_key do |name|
      ssl = data['server_zones'][name]['ssl'] || {}
      TLS.each do |key|
        n = ssl.fetch(key, 0)
        return unless counter?(n)
        tls[key] += n
      end
      row = {}
      %i[info success redirect client_errors server_errors bytes received seconds].each do |field|
        n = values.fetch("#{name}_#{field}", 0)
        return unless counter?(n) || (field == :seconds && n.is_a?(Float) && n.finite? && n >= 0)
        row[field] = n
      end
      row[:duration_seconds] = row.delete(:seconds)
      row[:requests] = row[:timed_requests] = row.values_at(:info,:success,:redirect,:client_errors,:server_errors).sum
      traffic[name == 'default_http' ? 'default' : name.tr('_', ':')] = row
    end
    failures = values.fetch('failures', 0)
    return unless counter?(failures)
    pages = {used: 0, free: 0}
    root.fetch('slabs').each_value do |slab|
      pages.each_key do |key|
        n = slab.fetch('pages').fetch(key.to_s)
        return unless counter?(n)
        pages[key] += n
      end
    end
    histograms = {}
    %w[request upstream].each do |key|
      entry = latency['metrics'][key]
      next unless entry
      hist = entry.fetch('hist')
      buckets = LIMITS.map { |le| hist.fetch(le) }
      sum = entry.fetch('sum')
      return unless buckets.all? { |n| counter?(n) } && buckets.each_cons(2).all? { |a,b| b >= a }
      return unless sum.is_a?(Numeric) && sum.finite? && sum >= 0
      histograms[key] = {buckets: buckets, sum: sum}
    end
    {traffic: traffic, tls: tls, pages: pages, failures: failures, histograms: histograms}
  end

  def summary(sample)
    return unless sample && sample[:traffic]
    pages = sample[:pages]
    result = sample[:tls].merge(failures: sample[:failures], pages: pages[:used],
      capacity: pages.values.sum, processing: sample[:servers].values.sum { |s| s[:processing] })
    sample[:histograms].each do |kind, hist|
      counts = hist[:buckets]
      next if counts.last.zero?
      result["#{kind}_mean"] = (1000 * hist[:sum] / counts.last.to_f).round(2)
      [50,95,99].each do |q|
        i = counts.index { |n| n * 100 >= q * counts.last }
        next if i == LIMITS.size - 1
        low = i.zero? ? 0 : LIMITS[i-1].to_f
        before = i.zero? ? 0 : counts[i-1]
        fraction = (counts.last * q / 100.0 - before) / (counts[i] - before)
        result["#{kind}_p#{q}"] = ((low + fraction * (LIMITS[i].to_f - low)) * 1000).round(2)
      end
    end
    result
  end

  def export_extra(output, sample)
    sample[:tls].each do |key, value|
      name = "angie_tls_#{key}_total"
      output << "# TYPE #{name} counter\n#{name} #{value}\n"
    end
    output << "# TYPE angie_slab_pages gauge\n"
    sample[:pages].each { |key,n| output << %(angie_slab_pages{state="#{key}"} #{n}\n) }
    output << "# TYPE angie_upstream_failures_total counter\nangie_upstream_failures_total #{sample[:failures]}\n"
    sample[:histograms].each do |key, hist|
      name = "angie_#{key}_duration_seconds"
      output << "# TYPE #{name} histogram\n"
      LIMITS.zip(hist[:buckets]).each do |le, count|
        output << %(#{name}_bucket{le="#{le == 'inf' ? '+Inf' : le}"} #{count}\n)
      end
      output << "#{name}_count #{hist[:buckets].last}\n#{name}_sum #{hist[:sum]}\n"
    end
  end

  def counter?(value) = value.is_a?(Integer) && INTEGER.cover?(value)
  private :counter?

  # Preserve existing log-based metric semantics. Native wire-byte totals,
  # native counters (including reload/restart resets) and status counts have
  # their own names. Export only current configured scopes, no host strings.
  def prometheus(sample, scopes)
    return '' unless sample
    allowed = scopes.to_h { |scope| [scope.tr(':', '_'), true] }.merge('default_http'=>true)
    output = +"# TYPE angie_http_protocol_requests_total counter\n"
    sample[:protocols].each { |name, value| output << %(angie_http_protocol_requests_total{protocol="#{name}"} #{value}\n) }
    fields = {
      requests: ['requests_total', 'counter'], processing: ['requests_processing', 'gauge'],
      discarded: ['requests_discarded_total', 'counter'], received: ['wire_bytes_received_total', 'counter'],
      sent: ['wire_bytes_sent_total', 'counter'], responses: ['responses_total', 'counter']
    }.freeze
    fields.each do |key, (name, type)|
      metric = "angie_http_#{name}"
      output << "# TYPE #{metric} #{type}\n"
      sample[:servers].each do |scope, row|
        next unless allowed.include?(scope)
        if key == :responses
          row[key].each { |code, count| output << %(#{metric}{scope="#{scope}",status="#{code}"} #{count}\n) }
        else
          output << %(#{metric}{scope="#{scope}"} #{row.fetch(key)}\n)
        end
      end
    end
    export_extra(output, sample) if sample[:traffic]
    output
  end
end
