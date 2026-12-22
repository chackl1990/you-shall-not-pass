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
  # A signal or scheduled restart interrupts the idle supervisor immediately.
  WAKE = Queue.new
  def wake
    WAKE << true if WAKE.empty?
  end

  def wait
    timeout = 5
    if @deadline
      remaining = @deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      # A certificate order can hold a restart past its scheduled time.
      timeout = remaining.positive? ? [remaining, timeout].min : 0.3
    end
    WAKE.pop(timeout: timeout)
  end

  def restarting? = !!@deadline
  def due?
    @deadline && Process.clock_gettime(Process::CLOCK_MONOTONIC) >= @deadline && !Certificates.ordering?
  end
  def progress = @progress
  def building? = !!@building

  def restart_target = restarting? ? @target : nil

  def gems_pending? = File.file?("#{GEM_DIR}/.runtime/pending.lock")

  def required
    actions = []
    actions << 'ruby' if File.directory?(File.expand_path('../.ysnp-next', __dir__)) || gems_pending? || RuntimePatch.prepared?('ruby')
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
    wake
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

  def nginx_current? = !!@nginx_current

  def prepare_patch(params, user)
    raise ArgumentError, 'Confirm the emergency update warning.' unless params['ack'] == '1'
    raise ArgumentError, 'Restart to apply the pending update first.' unless required.empty?
    component = params['component']
    force = params['force'] == '1'
    unless RuntimePatch::PARTS.include?(component) && !params.key?('version') && !params.key?('checksum') &&
           (!force || (component == 'nginx' && nginx_current?))
      raise ArgumentError, 'Choose a supported emergency update.'
    end
    patch = RuntimePatch.new(component, force: force)
    if component == 'nginx'
      @nginx_current = false
      label = 'NGINX'
      source = 'the stable APT repository'
      action = force ? 'reinstall' : 'update'
      @progress = 'Checking the NGINX APT repository and preparing the matching module. Keep the container running.'
    else
      label = 'Ruby'
      source = 'the official Ruby Docker image'
      action = 'update'
      @progress = 'Checking the official Ruby image and testing the interpreter. Keep the container running.'
    end
    Management.audit(user, "Requested #{label} #{action} from #{source}", 'admin')
    @building = true
    Thread.new do
      begin
        patch.build
        @progress = "#{label} package verified. Restart #{label} to activate it."
        Logbook.event('ruby_management', @progress)
      rescue RuntimePatch::Current
        @nginx_current = true if component == 'nginx'
        @progress = "#{label} · ✅ Up to date"
        Logbook.event('ruby_management', @progress)
      rescue StandardError => e
        @progress = "#{label} update failed. Check access to #{source}, available space and compatibility. Running software unchanged."
        Logbook.management "#{@progress} (#{e.class})"
      ensure
        @building = false
        Updates.release
      end
    end
  end
  private :prepare_patch

  def submit(params, user)
    raise Management::Forbidden unless user['admin'] == true
    action = params['action']
    raise ArgumentError, 'Unavailable outside the managed container.' unless enabled? && ACTIONS.include?(action)
    raise ArgumentError, 'An update task is already running.' unless Updates.reserve
    begin
      if %w[check_gems gems].include?(action)
        raise ArgumentError, 'This installation has no managed gem cache.' unless gem_cache?
        raise ArgumentError, 'Restart to apply the pending update first.' if required.include?('ruby')
        check = action == 'check_gems'
        Management.audit(user, check ? 'Checked available gems' : 'Requested background gem update', 'admin')
        worker = Thread.new do
          check ? check_gems : update_gems
        ensure
          Updates.release
        end
      elsif action == 'patch'
        worker = prepare_patch(params, user)
      else
        raise ArgumentError, 'Wait for certificate validation to finish.' if Certificates.ordering?
        target = TARGETS.fetch(action)
        if target == 'ruby'
          begin
            UpdateFiles.new.verify_pending
          rescue UpdateFiles::Invalid, JSON::ParserError, KeyError, TypeError, SystemCallError
            raise ArgumentError, 'Staged update failed verification. Ruby is still running. Check the update files.'
          end
        end
        Management.audit(user, "Requested #{target} restart", 'admin')
        # Let the POST and redirect finish before interrupting the listener.
        schedule(target, delay: 2)
      end
    ensure
      Updates.release unless worker || restarting?
    end
  end
end
