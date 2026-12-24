# frozen_string_literal: true

require 'socket'

# Private, inherited SOCK_SEQPACKET. No pathname, network listener, generic
# shell or user-provided arguments. Each packet is one bounded request.
module Supervisor
  extend self
  MAX = 96
  LOCK = Mutex.new

  def attach!
    return unless (fd = ENV.delete('YSNP_CONTROL_FD'))
    @connection = UNIXSocket.for_fd(Integer(fd))
    @connection.close_on_exec = true
  end

  def connected? = !!@connection

  def request(command)
    LOCK.synchronize do
      raise ArgumentError unless command.bytesize.between?(1, MAX)
      @connection.send(command, 0)
      loop do
        result = @connection.recv(MAX)
        raise IOError, 'Supervisor disconnected' if !result || result.empty?
        if result == 'profile-on' || result == 'profile-off'
          yield(result == 'profile-on') if block_given?
        else
          return result
        end
      end
    end
  end

  def nginx(command)
    LOCK.synchronize do
      @connection.send(command, 0)
      response = @connection.recv(MAX)
      return [nil, nil, nil] if response == 'stopped'
      status = /\A([1-9]\d{0,9}) ([01])\z/.match(response)
      raise IOError, 'Angie supervision failed' unless status
      [Integer(status[1]), status[2] == '1', @connection.recv_io]
    end
  end

  def rotated_token
    return unless LOCK.try_lock
    begin
      @connection.send('metrics-token', 0)
      value = @connection.recv(132)
      value if /\A[A-Za-z0-9_-]{32,128}\z/.match?(value)
    ensure
      LOCK.unlock
    end
  end

  # Never queue monitoring behind a long-running package operation.
  def metrics(public_pid, relay_pid)
    return unless LOCK.try_lock
    begin
      @connection.send("process-stats #{public_pid.to_i} #{relay_pid.to_i}", 0)
      packet = @connection.recv(16_384)
      raise IOError if !packet || packet.empty?
      packet.split(';').to_h do |line|
        pid, *data = line.split(',')
        [pid.to_i, data]
      end
    ensure
      LOCK.unlock
    end
  end
end
