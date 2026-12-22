# frozen_string_literal: true

require_relative 'updates'
require_relative 'runtime_patch'

module Maintenance
  extend self
  TARGETS = {'restart'=>'docker', 'restart_ruby'=>'ruby', 'restart_nginx'=>'nginx'}.freeze
  ACTIONS = (TARGETS.keys + %w[check_gems gems patch]).freeze
  GEM_DIR = File.expand_path('../gems', __dir__)

  def enabled? = ENV['YSNP_CONTAINER'] == '1' && !!@supervised
  def supervise! = @supervised = true
  def restarting? = !!@deadline
  def due?
    @deadline && Process.clock_gettime(Process::CLOCK_MONOTONIC) >= @deadline && !Certificates.ordering?
  end
  def progress = @progress
  def building? = !!@building

  def restart_target = restarting? ? @target : nil

  def gems_pending? = File.file?("#{GEM_DIR}/.runtime/pending.lock")

  def required
    return ['docker'] if File.directory?(File.expand_path('../.ysnp-next', __dir__))
    actions = []
    actions << 'ruby' if gems_pending? || RuntimePatch.prepared?('ruby')
    actions << 'nginx' if RuntimePatch.prepared?('nginx')
    actions
  end

  def finished(message)
    @progress = message
    @deadline = @target = nil
    Updates.release
    Logbook.event('ruby_management', message)
  end

  def gem_status
    path = "#{GEM_DIR}/.runtime/status"
    File.read(path, 512) if File.file?(path)
  end

  def gem_cache? = ENV['GEM_HOME'] == GEM_DIR

  def gem_changes
    JSON.parse(File.read("#{GEM_DIR}/.runtime/available.json"))
  rescue SystemCallError, JSON::ParserError
    []
  end

  def automatic_gems(startup: false)
    return unless enabled? && gem_cache? && ENV['YSNP_DISABLE_GEM_UPDATE'] != '1'
    return unless required.empty? && Updates.reserve
    begin
      return check_gems unless startup
      if update_gems && gems_pending?
        Logbook.management 'Compatible gems installed. Restarting Ruby to activate them.'
        schedule('ruby', delay: 0)
      end
    ensure
      Updates.release unless restarting?
    end
  end

  def check_gems = gem_task('--check')
  def update_gems = gem_task('--update')

  def gem_task(mode)
    @building = true
    @progress = mode == '--check' ? 'Checking compatible gem versions.' : 'Preparing compatible gems in the background.'
    # Do not let bundle exec inject the running Gemfile into the installer.
    env = Bundler.unbundled_env.merge('GEM_HOME'=>GEM_DIR)
    env['RUBYLIB'] = ENV['RUBYLIB'] unless ENV['YSNP_CONTAINER']
    ok = system(env, RbConfig.ruby, File.expand_path('../bin/prepare-gems', __dir__), mode,
                unsetenv_others: true, close_others: true)
    @progress = ok ? gem_status : 'Gem update failed. Running dependencies unchanged.'
    Logbook.event('ruby_management', @progress)
    ok
  rescue StandardError => e
    @progress = 'Gem update failed. Running dependencies unchanged.'
    Logbook.management "#{@progress} (#{e.class})"
    false
  ensure
    @building = false
  end

  def schedule(target, delay:)
    @target = target
    @deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + delay
  end
  private :schedule

  def restore
    raise ArgumentError, 'Restore requires the managed Docker container.' unless enabled?
    raise ArgumentError, 'An update task is already running.' unless Updates.reserve
    begin
      raise ArgumentError, 'Activate prepared updates before restoring a snapshot.' unless required.empty?
      raise ArgumentError, 'Wait for certificate validation to finish.' if Certificates.ordering?
      yield
      schedule('docker', delay: 2)
    ensure
      Updates.release unless restarting?
    end
  end

  def submit(params, user)
    raise Management::Forbidden unless user['admin'] == true
    action = params['action']
    raise ArgumentError, 'Unavailable outside the managed container.' unless enabled? && ACTIONS.include?(action)
    raise ArgumentError, 'An update task is already running.' unless Updates.reserve
    begin
      if %w[check_gems gems].include?(action)
        raise ArgumentError, 'This installation has no managed gem cache.' unless gem_cache?
        raise ArgumentError, 'Restart to apply the pending update first.' if (required & %w[docker ruby]).any?
        check = action == 'check_gems'
        Management.audit(user, check ? 'Checked available gems' : 'Requested background gem update', 'admin')
        worker = Thread.new do
          check ? check_gems : update_gems
        ensure
          Updates.release
        end
      elsif action == 'patch'
        raise ArgumentError, 'Confirm the emergency update warning.' unless params['ack'] == '1'
        raise ArgumentError, 'Restart to apply the pending update first.' if UpdateFiles.new.pending || RuntimePatch.pending?
        unless params['component'] == 'nginx' && !params.key?('version') && !params.key?('checksum')
          raise ArgumentError, 'Use the NGINX APT button. Ruby requires an image update.'
        end
        patch = RuntimePatch.new
        Management.audit(user, 'Requested NGINX update from the stable APT repository', 'admin')
        @building = true
        @progress = 'Checking the NGINX APT repository and preparing the matching module. Keep the container running.'
        worker = Thread.new do
          begin
            patch.build
            @progress = 'NGINX package verified. Restart NGINX to activate it.'
            Logbook.event('ruby_management', @progress)
          rescue RuntimePatch::Current
            @progress = 'No newer NGINX package in the installed stable series. Check the security advisory and the image version.'
            Logbook.event('ruby_management', @progress)
          rescue StandardError => e
            @progress = 'NGINX update failed. Check Docker logs for APT, module build or configuration errors. Running software unchanged.'
            Logbook.management "#{@progress} (#{e.class})"
          ensure
            @building = false
            Updates.release
          end
        end
      else
        raise ArgumentError, 'Wait for certificate validation to finish.' if Certificates.ordering?
        target = TARGETS.fetch(action)
        Management.audit(user, "Requested #{target} restart", 'admin')
        # Let the POST and redirect finish before interrupting the listener.
        schedule(target, delay: 2)
      end
    ensure
      Updates.release unless worker || restarting?
    end
  end
end
