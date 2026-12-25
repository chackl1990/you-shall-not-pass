# frozen_string_literal: true

# Shared only by the certificate worker and management Puma threads.
module HttpChallenge
  extend self
  MISS = 461
  PREFIX = '/.well-known/acme-challenge/'
  TOKEN = /\A[A-Za-z0-9_-]{1,256}\z/
  TTL = 300
  @lock = Mutex.new
  @entries = {}

  def with_token(domain, token, content)
    raise ArgumentError, 'Invalid HTTP-01 challenge' unless TOKEN.match?(token) && !domain.to_s.empty?
    key = [domain.downcase, token.dup.freeze]
    entry = [content.dup.freeze, Process.clock_gettime(Process::CLOCK_MONOTONIC) + TTL]
    @lock.synchronize do
      raise ArgumentError, 'HTTP-01 challenge already active' if @entries.key?(key)
      @entries[key] = entry
    end
    begin
      yield
    ensure
      @lock.synchronize { @entries.delete(key) }
    end
  end

  def lookup(domain, token)
    entry = @lock.synchronize { @entries[[domain.downcase, token]] }
    entry.first if entry && Process.clock_gettime(Process::CLOCK_MONOTONIC) < entry.last
  end
end
