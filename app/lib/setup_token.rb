# frozen_string_literal: true

require 'socket'

# Only the running management process holds the verifier and deadline. This
# socket has no HTTP handler and is never referenced by the NGINX config.
class SetupToken
  TTL = 10 * 60
  REQUEST = "issue\n"

  def self.path(data) = File.join(data, 'run', 'setup.sock')

  def self.connect(&block)
    UNIXSocket.open(path(ENV.fetch('DATA', '/data')), &block)
  end

  def initialize
    @lock = Mutex.new
  end

  def start
    return unless Store.all('users').empty?
    @path = self.class.path(Store.data)
    File.unlink(@path) if File.socket?(@path)
    @server = UNIXServer.new(@path)
    File.chmod(0o600, @path)
    @thread = Thread.new do
      Thread.current.name = 'setup-token'
      until @server.closed?
        begin
          serve(@server.accept)
        rescue IOError, SystemCallError
          sleep 0.1 unless @server.closed?
        end
      end
    end
  end

  def stop
    @server&.close
    @thread&.join(0.1)
    File.unlink(@path) if @path && File.socket?(@path)
  end

  def valid?(token)
    @lock.synchronize { matches?(token) }
  end

  # Password hashing can race with expiration or a new command. Recheck
  # inside the write transaction and serialize issuance through commit.
  def consume(token)
    user = @lock.synchronize do
      created = Store.db.transaction(mode: :immediate) do
        next unless Store.all('users').empty? && matches?(token)
        yield
      end
      @verifier = nil if created
      created
    end
    stop if user
    user
  end

  private

  def now = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def matches?(token)
    @verifier = nil if @verifier && now >= @deadline
    @verifier && OpenSSL.fixed_length_secure_compare(@verifier, Identity.digest(token))
  end

  def serve(client)
    client.timeout = 2
    return unless client.getpeereid.first == Process.euid
    return unless client.read(REQUEST.bytesize + 1) == REQUEST
    @lock.synchronize do
      return unless Store.all('users').empty?
      token = SecureRandom.urlsafe_base64(32)
      @verifier = Identity.digest(token)
      @deadline = now + TTL
      client.puts(token)
    end
  rescue IOError, SystemCallError, Sequel::Error
    # Fail closed without logging the request or response.
    nil
  ensure
    client.close
  end
end
