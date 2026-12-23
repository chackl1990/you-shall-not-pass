# frozen_string_literal: true

require_relative 'nginx_service'
require_relative 'supervisor'

# Management keeps its local log reader and readiness checks. Only the
# supervisor can create, reap or replace a master process.
class ManagedNginx < NginxService
  def initialize
    @data = File.expand_path(ENV.fetch('DATA', '/data'))
    @dir = File.join(@data, 'nginx')
    @runtime = RuntimeDirectory.nginx(@data)
    @config = File.join(@dir, 'nginx.conf')
    attach('nginx-state')
  end

  def attach(command)
    @pid, @isolated, @reader = Supervisor.nginx(command)
    @reader.close_on_exec = true if @reader
    Isolation.report(:nginx, @isolated)
  end

  def launch = attach('nginx-start')
  def alive? = !!@pid

  def stop
    # Final shutdown belongs to the supervisor. During a live Angie restart,
    # wait for the old master to exit before asking for the next one.
    if @pid && Supervisor.request('nginx-stop') != 'ok'
      raise IOError, 'Could not stop Angie'
    end
    @pid = nil
    pause_errors
    @reader&.close
    Isolation.report(:nginx, nil)
  end
end
