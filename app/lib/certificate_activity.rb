# frozen_string_literal: true

# Shared by the certificate worker, diagnostics and maintenance in Management.
# No lock is held during network IO; admission and restart reservation are atomic.
module CertificateActivity
  extend self
  LOCK = Mutex.new
  @active = 0

  def busy? = LOCK.synchronize { @active.positive? }

  def work
    entered = LOCK.synchronize do
      next false if @reserved || (defined?(Maintenance) && Maintenance.restarting?)
      @active += 1
      true
    end
    return unless entered
    begin
      yield
    ensure
      LOCK.synchronize { @active -= 1 }
    end
  end

  def work!
    entered = false
    result = work do
      entered = true
      yield
    end
    raise ArgumentError, 'A restart is pending. Wait for services to start again.' unless entered
    result
  end

  def reserve_restart
    reserved = LOCK.synchronize do
      next false if @active.positive? || @reserved
      @reserved = true
    end
    raise ArgumentError, 'Wait for certificate tests and issuance to finish.' unless reserved
    begin
      yield
    ensure
      LOCK.synchronize { @reserved = false }
      # Wake a worker that was unable to enter while preparing a restart.
      Certificates.resume_worker unless Maintenance.restarting?
    end
  end
end
