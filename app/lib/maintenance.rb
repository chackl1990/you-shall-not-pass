# frozen_string_literal: true

require_relative 'gem_paths'
require_relative 'isolation'
require_relative 'supervisor'
require_relative 'updates'
require_relative 'runtime_patch'
require_relative 'certificate_activity'

module Maintenance
  extend self
  TARGETS = {'restart'=>'docker', 'restart_ruby'=>'ruby', 'restart_nginx'=>'nginx'}.freeze
  ACTIONS = (TARGETS.keys + %w[check_gems gems patch check_patch]).freeze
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
  def certificate_busy? = CertificateActivity.busy? || Certificates.ordering?
  def due?
    @deadline && Process.clock_gettime(Process::CLOCK_MONOTONIC) >= @deadline && !certificate_busy?
  end
  def progress = @progress
  def building? = !!@building

  def restart_target = restarting? ? @target : nil

  def gems_pending? = File.file?("#{GEM_DIR}/.runtime/pending.lock")

  def required
    actions = []
    actions << 'docker' if Isolation.pending?
    actions << 'ruby' if File.directory?(File.expand_path('../.ysnp-next', __dir__)) || gems_pending? || RuntimePatch.prepared?('ruby')
    actions << 'nginx' if RuntimePatch.prepared?('nginx')
    actions
  end

  def finished(message)
    @progress = message
    @deadline = @target = nil
    Updates.release
    Certificates.resume_worker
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

  def automatic_gems
    return unless enabled? && gem_cache? && ENV['YSNP_DISABLE_GEM_UPDATE'] != '1'
    return unless required.empty? && Updates.reserve
    begin
      check_gems
    ensure
      Updates.release
    end
  end

  def check_gems = gem_task('--check')
  def update_gems(name = nil) = gem_task('--update', name)

  def gem_task(mode, name = nil)
    @building = true
    @progress = mode == '--check' ? 'Checking compatible gem versions.' : 'Preparing compatible gems in the background.'
    command = mode == '--check' ? 'gems-check' : 'gems-update'
    command = "gems-update #{name}" if name
    ok = Supervisor.request(command) { |on| Isolation.report(:gems, on) } == 'ok'
    @progress = ok ? gem_status : 'Gem update failed. Running dependencies unchanged.'
    Logbook.event('ruby_management', @progress)
    ok
  rescue StandardError => e
    @progress = 'Gem update failed. Running dependencies unchanged.'
    Logbook.management "#{@progress} (#{e.class})"
    false
  ensure
    Isolation.report(:gems, nil)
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
      CertificateActivity.reserve_restart do
        raise ArgumentError, 'Wait for certificate tests and issuance to finish.' if Certificates.ordering?
        yield
        schedule('docker', delay: 2)
      end
    ensure
      Updates.release unless restarting?
    end
  end

  @patch_status = {}
  def patch_status(component)
    return :prepared if RuntimePatch.prepared?(component)
    @patch_status[component]
  end
  def angie_current? = patch_status('nginx') == :current

  def check_runtimes
    RuntimePatch::PARTS.each do |component|
      next if RuntimePatch.prepared?(component)
      @patch_status[component] = :checking
      RuntimePatch.new(component).check
      @patch_status[component] = :available
    rescue RuntimePatch::Current
      @patch_status[component] = :current
    rescue StandardError => e
      @patch_status[component] = :failed
      Logbook.management "#{component} version check failed (#{e.class})."
    end
  end

  def prepare_patch(params, user)
    check = params['action'] == 'check_patch'
    raise ArgumentError, 'Confirm the emergency update warning.' unless check || params['ack'] == '1'
    raise ArgumentError, 'Restart to apply the pending update first.' unless required.empty?
    component = params['component']
    force = params['force'] == '1'
    unless RuntimePatch::PARTS.include?(component) && !params.key?('version') && !params.key?('checksum') &&
           (!force || (!check && component == 'nginx' && angie_current?))
      raise ArgumentError, 'Choose a supported emergency update.'
    end
    patch = RuntimePatch.new(component, force: force)
    label, source = component == 'nginx' ? ['Angie', 'the stable APT repository'] : ['Ruby', 'the official Ruby Docker image']
    action = check ? 'version check' : (force ? 'reinstall' : 'update')
    Management.audit(user, "Requested #{label} #{action} from #{source}", 'admin')
    @patch_status[component] = :checking
    @progress = check ? "Checking #{label} against #{source}." : "Preparing #{label} from #{source}. Keep the container running."
    @building = true
    Thread.new do
      begin
        if check
          patch.check
          @patch_status[component] = :available
          @progress = "#{label} · Update available. Select Prepare to download and test the patch."
        else
          patch.build
          @patch_status.delete(component)
          @progress = "#{label} package verified. Restart #{label} to activate it."
        end
        Logbook.event('ruby_management', @progress)
      rescue RuntimePatch::Current
        @patch_status[component] = :current
        @progress = nil
        Logbook.event('ruby_management', "#{label} · ✅ Up to date")
      rescue StandardError => e
        @patch_status[component] = :failed
        @progress = "#{label} #{action} failed. Check access to #{source}, available space and compatibility. Running software unchanged."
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
        raise ArgumentError, 'Gem installation is blocked. Review Settings → Security.' if !check && Isolation.blocked?
        name = params['gem_name']
        if params.key?('gem_name')
          valid = !check && name.is_a?(String) && /\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}\z/.match?(name)
          unless valid && gem_changes.any? { |gem, current, available| gem == name && current && available }
            raise ArgumentError, 'Check gems and select an available update.'
          end
        end
        Management.audit(user, check ? 'Checked available gems' : "Requested background gem update for #{name || 'all gems'}", 'admin')
        worker = Thread.new do
          check ? check_gems : update_gems(*Array(name))
        ensure
          Updates.release
        end
      elsif %w[patch check_patch].include?(action)
        worker = prepare_patch(params, user)
      else
        CertificateActivity.reserve_restart do
          raise ArgumentError, 'Wait for certificate tests and issuance to finish.' if Certificates.ordering?
          target = TARGETS.fetch(action)
          if target == 'ruby'
            begin
              UpdateFiles.new.verify_pending(discard: false)
            rescue UpdateFiles::Invalid, JSON::ParserError, KeyError, TypeError, SystemCallError
              raise ArgumentError, 'Staged update failed verification. Ruby is still running. Check the update files.'
            end
          end
          Management.audit(user, "Requested #{target} restart", 'admin')
          # Let the POST and redirect finish before interrupting the listener.
          schedule(target, delay: 2)
        end
      end
    ensure
      Updates.release unless worker || restarting?
    end
  end
end
