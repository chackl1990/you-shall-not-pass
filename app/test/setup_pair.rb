# frozen_string_literal: true

# Local test sandboxes can allow socketpair(2) while blocking bind(2).
# Use an inherited private pair for a single command in those tests only.
require_relative '../lib/setup_token'
raise 'Expected a private test socket' if ENV['YSNP_CONTAINER'] || !$stdin.stat.socket?

class SetupToken
  def start
    return unless Store.all('users').empty?
    @thread = Thread.new { serve(UNIXSocket.for_fd(0)) }
  end

  def self.connect
    yield UNIXSocket.for_fd(0)
  end
end
