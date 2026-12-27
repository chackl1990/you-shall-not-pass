# frozen_string_literal: true

require 'rbconfig'
require 'fileutils'
require 'tmpdir'
require_relative 'isolation'

# Called by the supervisor. Only fixed actions, a bounded gem name or a valid
# commit ID cross the private channel. Never accept paths, a script, an
# environment or a download URL from Management.
module UpdateJob
  extend self
  APP = File.expand_path('..', __dir__)
  ROOT = '/opt/ysnp'
  STAGE = /\Aapp-stage ([0-9a-f]{40})(?: (main|release))?\z/
  PATCH = /\Apatch-(ruby|nginx)-(check|build|force)\z/
  SINGLE_GEM = /\Agems-update ([a-zA-Z0-9][a-zA-Z0-9_.-]{0,79})\z/
  GEMS = {'gems-check'=>'--check', 'gems-update'=>'--update'}.freeze

  LOCK = Mutex.new
  FINISHED = ConditionVariable.new

  # Only called at supervisor shutdown. A worker can be waiting on a package
  # tool or a compiler, so signal its private process group, including those
  # descendants. There is no timer, poll or resident worker in steady state.
  def cancel!
    LOCK.synchronize do
      @cancelled = true
      return unless @pid
      pid = @pid
      Process.kill('TERM', -pid)
      FINISHED.wait(LOCK, 2) if @pid == pid
      Process.kill('KILL', -pid) if @pid == pid
    rescue Errno::ESRCH
      # The last group member exited while shutdown was in progress.
    end
  end

  def run(command, &report)
    return 'failed' if LOCK.synchronize { @cancelled }
    case command
    when 'patch-confirm', 'patch-nginx-confirm'
      FileUtils.rm_f("#{ROOT}/nginx.trial")
      FileUtils.rm_f("#{ROOT}/ruby.trial") if command == 'patch-confirm'
      'ok'
    when 'patch-nginx-activate'
      return 'failed' unless File.symlink?("#{ROOT}/nginx.next")
      system({'PATH'=>'/usr/bin:/bin'}, '/bin/sh', "#{APP}/bin/activate-runtime", 'nginx',
             close_others: true, unsetenv_others: true, exception: true)
      'ok'
    when SINGLE_GEM
      return 'unsafe' if Isolation.blocked? || ENV['GEM_HOME'] != "#{APP}/gems"
      launch('gems-update', gem_name: SINGLE_GEM.match(command)[1], &report)
    when *GEMS.keys
      return 'unsafe' unless ENV['GEM_HOME'] == "#{APP}/gems"
      return 'unsafe' if Isolation.blocked? && command == 'gems-update'
      launch(command, &report)
    when STAGE
      stage(command, &report)
    when PATCH
      patch(command, $1, $2, &report)
    else
      'unsafe'
    end
  rescue StandardError => e
    warn "Maintenance job failed (#{e.class})"
    'failed'
  end

  private

  def stage(command, &report)
    dest = "#{APP}/.ysnp-next"
    return 'unsafe' if File.exist?(dest) || File.symlink?(dest)
    work = Dir.mktmpdir('.ysnp-download-', APP)
    status = launch(command, work, &report)
    File.rename(work, dest) if status.split.first == 'ok'
    status
  ensure
    FileUtils.remove_entry_secure(work) if work && File.directory?(work)
  end

  def patch(command, component, action, &report)
    published = false
    return 'unsafe' if action == 'force' && component != 'nginx'
    return launch(command, &report) if command == 'patch-ruby-check'
    FileUtils.mkdir_p(ROOT, mode: 0o700)
    raise IOError unless File.realpath(ROOT) == ROOT
    if action != 'check'
      return 'unsafe' if File.symlink?("#{ROOT}/#{component}.next")
      target = Dir.mktmpdir("#{component}-", ROOT)
    end
    Dir.mktmpdir('build-', ROOT) do |work|
      result = launch(command, work, target, &report)
      if target && result == 'ok'
        File.symlink(target, "#{ROOT}/#{component}.next")
        published = true
      end
      result
    end
  ensure
    FileUtils.remove_entry_secure(target) if target && !published
  end

  def launch(command, work = nil, target = nil, gem_name: nil)
    env = Isolation.installer_env
    if (mode = GEMS[command])
      env['YSNP_GEM_REPORT'] = '3'
      args = ["#{APP}/bin/prepare-gems", mode, gem_name].compact
    else
      env.merge!(ENV.to_h.slice('BUNDLE_GEMFILE', 'YSNP_CONTAINER', 'BUNDLE_PATH__SYSTEM', 'BUNDLE_FROZEN', 'YSNP_ALLOW_UNSIGNED_MAIN'))
      env['PATH'] = '/opt/ysnp/nginx/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
      args = ["#{APP}/bin/update-job", command, work, target].compact
    end
    env['RUBYLIB'] = ENV['RUBYLIB'] unless ENV['YSNP_CONTAINER']
    reader, writer = IO.pipe
    pid = LOCK.synchronize do
      return 'failed' if @cancelled || @pid
      @pid = Process.spawn(env, RbConfig.ruby, '--disable=all', *args, chdir: APP,
                           3=>writer, unsetenv_others: true, close_others: true,
                           in: File::NULL, pgroup: true)
    end
    writer.close
    state = reader.read(1)
    yield(state == '1') if block_given? && state
    code = reap(pid)
    pid = nil
    return 'failed' if LOCK.synchronize { @cancelled }
    return 'failed' unless %w[0 1].include?(state) && (!Isolation.available? || state == '1')
    result = {0=>'ok', 10=>'current', 11=>'unsafe'}.fetch(code, 'failed')
    if STAGE.match?(command)
      info = reader.read(72)
      result += " #{info}" if info && /\A[0-9,\-]{1,71}\z/.match?(info)
    end
    result
  ensure
    reader&.close
    writer&.close
    reap(pid) if pid
  end

  def reap(pid)
    Process.wait2(pid).last.exitstatus
  ensure
    LOCK.synchronize do
      @pid = nil
      FINISHED.broadcast
    end
  end
end
