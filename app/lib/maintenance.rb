# frozen_string_literal: true

require_relative 'updates'
require_relative 'runtime_patch'

module Maintenance
  extend self
  ACTIONS = %w[restart gems patch].freeze

  def enabled? = ENV['YSNP_CONTAINER'] == '1' && !!@supervised
  def supervise! = @supervised = true
  def restarting? = !!@deadline
  def due? = @deadline && Process.clock_gettime(Process::CLOCK_MONOTONIC) >= @deadline
  def progress = @progress
  def building? = !!@building

  def gem_status
    path = '/app/gems/.runtime/status'
    File.read(path, 512) if File.file?(path)
  end

  def submit(params, user)
    raise Management::Forbidden unless user['admin'] == true
    action = params['action']
    raise ArgumentError, 'Unavailable outside the managed container.' unless enabled? && ACTIONS.include?(action)
    raise ArgumentError, 'An update task is already running.' unless Updates.reserve
    begin
      if action == 'patch'
        raise ArgumentError, 'Confirm the emergency update warning.' unless params['ack'] == '1'
        raise ArgumentError, 'Restart to apply the pending update first.' if UpdateFiles.new.pending || RuntimePatch.pending?
        patch = RuntimePatch.new(params['component'], params['version'], params['checksum'])
        Management.audit(user, "Requested emergency #{patch.label} build", 'admin')
        @building = true
        @progress = "Building #{patch.label}. Keep the container running."
        worker = Thread.new do
          begin
            patch.build
            @progress = "#{patch.label} prepared. Restart to activate it."
            Logbook.event('ruby_management', @progress)
          rescue StandardError => e
            @progress = "Emergency build failed during #{patch.step}. Running software unchanged."
            Logbook.management "#{@progress} (#{e.class})"
          ensure
            @building = false
            Updates.release
          end
        end
      else
        raise ArgumentError, 'Wait for certificate validation to finish.' if Certificates.ordering?
        Management.audit(user, action == 'gems' ? 'Requested gem refresh and restart' : 'Requested container restart', 'admin')
        File.write('/opt/.ysnp-refresh-gems', '1', mode:'w', perm:0600) if action == 'gems'
        # Allow the POST response to flush. The supervisor performs the same
        # graceful shutdown as SIGTERM. Compose restarts the entire container.
        @deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2
      end
    ensure
      Updates.release unless worker || restarting?
    end
  end
end
