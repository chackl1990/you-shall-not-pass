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
    parse(body) if body
  rescue StandardError
    nil
  end

  def parse(body)
    data = JSON.parse(body, max_nesting: 12)
    zones = data.fetch('server_zones')
    metric = data.fetch('metric_zones').fetch('ysnp_protocol')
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
    {protocols: PROTOCOLS.to_h { |name| [name, protocols.fetch(name, 0)] }, servers: servers}
  rescue JSON::ParserError, KeyError, TypeError, NoMethodError, ArgumentError
    nil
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
    output
  end
end
