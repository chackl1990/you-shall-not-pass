# frozen_string_literal: true

require_relative 'proxy'

# The only endpoint is the same private listener used for reload checks.
# Return nil when unavailable so monitoring can distinguish gaps from zeros.
module NginxStatus
  extend self
  FIELDS = %i[active accepted handled requests reading writing waiting].freeze
  LIMIT = 4096
  TIMEOUT = 0.25
  REQUEST = "GET /stub_status HTTP/1.0\r\nConnection: close\r\n\r\n"
  STATUS = /\AActive\ connections:\s+(\d{1,20})\s+
            server\ accepts\ handled\ requests\s+
            (\d{1,20})\s+(\d{1,20})\s+(\d{1,20})\s+
            Reading:\s+(\d{1,20})\s+Writing:\s+(\d{1,20})\s+Waiting:\s+(\d{1,20})\s*\z/x

  def read
    body = response(REQUEST, limit: LIMIT)
    match = STATUS.match(body) if body
    return unless match
    result = {}
    FIELDS.each_with_index { |field, i| result[field] = match[i+1].to_i }
    result
  end

  # Request strings are constants owned by the two monitoring readers.
  # Bound memory and time even if a response is truncated or malformed.
  def response(request, limit:)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + TIMEOUT
    Proxy.status_address.connect(timeout: TIMEOUT) do |io|
      return unless io.write_nonblock(request, exception: false) == request.bytesize
      buffer = +''.b
      # Large API responses span several reads. Reuse a single scratch
      # buffer for this connection, keeping the deadline and byte cap.
      chunk = +''.b
      while buffer.bytesize < limit
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        return unless remaining.positive? && io.wait_readable(remaining)
        read = io.read_nonblock([limit - buffer.bytesize, 16_384].min, chunk, exception: false)
        return response_body(buffer) if read.nil?
        buffer << read unless read == :wait_readable
      end
      nil
    end
  rescue StandardError
    nil
  end

  private

  def response_body(raw)
    headers, body = raw.split("\r\n\r\n", 2)
    return unless body && headers.match?(/\AHTTP\/1\.[01] 200 /)
    length = headers[/^Content-Length:\s*(\d+)\r?$/i, 1]
    return if length && length.to_i != body.bytesize
    body
  end
end
