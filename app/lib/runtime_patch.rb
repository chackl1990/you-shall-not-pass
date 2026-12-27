# frozen_string_literal: true

require 'fileutils'
require 'tmpdir'
require 'open3'

# Stage verified runtime files in the container layer. Activation is a separate restart.
class RuntimePatch
  class Current < StandardError; end

  ROOT = '/opt/ysnp'
  PARTS = %w[ruby nginx].freeze

  def self.prepared?(part) = File.symlink?("#{ROOT}/#{part}.next")
  def self.pending? = PARTS.any? { |part| prepared?(part) }
  def self.active? = PARTS.any? { |part| File.symlink?("#{ROOT}/#{part}") }

  def self.supervised? = defined?(Supervisor) && Supervisor.connected?

  def self.confirm
    return if @confirmed || ENV['YSNP_CONTAINER'] != '1'
    confirm_trials(PARTS, 'patch-confirm')
    @confirmed = true
  end

  def self.confirm_angie
    confirm_trials(['nginx'], 'patch-nginx-confirm')
  end

  def self.confirm_trials(parts, command)
    return unless parts.any? { |part| File.exist?("#{ROOT}/#{part}.trial") }
    if supervised?
      raise IOError unless Supervisor.request(command) == 'ok'
    else
      parts.each { |part| FileUtils.rm_f("#{ROOT}/#{part}.trial") }
    end
  end

  def self.activate_angie
    if supervised?
      raise IOError unless Supervisor.request('patch-nginx-activate') == 'ok'
    else
      system('sh', 'bin/activate-runtime', 'nginx', exception: true)
    end
    ENV['PATH'] = ["#{ROOT}/nginx/bin", *ENV.fetch('PATH').split(':')].uniq.join(':')
    ENV['NGINX_HEADERS_MODULE'] = "#{ROOT}/nginx/ngx_http_headers_more_filter_module.so"
    @angie_version = nil
  end

  def self.angie_version
    @angie_version ||= begin
      binary = 'angie'
      if ENV['YSNP_CONTAINER']
        active = "#{ROOT}/nginx/bin/angie"
        binary = File.executable?(active) ? active : '/usr/sbin/angie'
      end
      output, status = Open3.capture2e(binary, '-v')
      output[%r{^Angie version: Angie/(\d+\.\d+\.\d+)(?: \([^\r\n]*\))?$}i, 1] if status.success?
    end
  rescue SystemCallError
    nil
  end

  def initialize(component = 'nginx', force: false)
    raise ArgumentError, 'Unknown emergency update.' unless PARTS.include?(component)
    @component = component
    @force = force
    return if component == 'ruby'
    @current = self.class.angie_version
    raise ArgumentError, 'Unknown Angie version.' unless @current&.match?(/\A\d+\.\d+\.\d+\z/)
  end

  def check
    return remote('check') if self.class.supervised?
    return prepare(nil) if @component == 'ruby'
    FileUtils.mkdir_p(self.class::ROOT, mode: 0o700)
    Dir.mktmpdir('check-', self.class::ROOT) { |work| prepare(work) }
  end

  def build
    return remote(@force ? 'force' : 'build') if self.class.supervised?
    root = self.class::ROOT
    FileUtils.mkdir_p(root, mode: 0o700)
    target = Dir.mktmpdir("#{@component}-", root)
    Dir.mktmpdir('build-', root) { |work| prepare(work, target) }
    File.symlink(target, "#{root}/#{@component}.next")
    staged = true
  ensure
    FileUtils.remove_entry_secure(target) if target && !staged
  end

  # Under the supervisor these are the only writable directories. The
  # worker never publishes a runtime or writes through its active symlink.
  def prepare(work, target = nil)
    if @component == 'nginx'
      target ? prepare_angie(work, target) : prepare_angie(work, work, mode: 'check')
    elsif target
      prepare_ruby(work, target)
    else
      require_relative 'ruby_registry'
      begin
        RubyRegistry.new.fetch(nil, check_only: true)
      rescue RubyRegistry::Current
        raise Current
      end
    end
  end

  private

  def remote(action)
    result = Supervisor.request("patch-#{@component}-#{action}") { |on| Isolation.report(:updater, on) }
    raise Current if result == 'current'
    raise IOError unless result == 'ok'
    true
  ensure
    Isolation.report(:updater, nil)
  end

  def prepare_angie(work, target, mode: @force ? 'force' : 'update')
    env = {'PATH'=>'/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'HOME'=>work,
           'LANG'=>'C.UTF-8', 'TMPDIR'=>work}
    script = File.expand_path('../bin/build-patch', __dir__)
    unless system(env, '/bin/sh', script, target, @current, mode,
                  chdir: work, unsetenv_others: true, close_others: true)
      raise Current if $?&.exitstatus == 10
      raise IOError, 'Angie package preparation failed.'
    end
  end

  def prepare_ruby(work, target)
    require_relative 'ruby_registry'
    require_relative 'ruby_layer'
    version = RubyRegistry.new.fetch(work) { |archive| RubyLayer.extract(archive, target) }
    raise IOError unless version.rpartition('.').first == RUBY_VERSION.rpartition('.').first &&
                         Gem::Version.new(version) > Gem::Version.new(RUBY_VERSION)
    preflight(target, version, work)
  rescue RubyRegistry::Current
    raise Current
  end

  # Use a clean interpreter with the installed application bundle and a real
  # isolated portal. Never point the running installation at untested files.
  def preflight(target, version, work)
    ruby = File.join(target, 'bin/ruby')
    raise IOError unless File.executable?(ruby) && File.realpath(ruby).start_with?("#{target}/")
    env = ENV.to_h.slice('GEM_HOME', 'BUNDLE_GEMFILE', 'BUNDLE_PATH__SYSTEM', 'BUNDLE_FROZEN',
                         'BUNDLE_SILENCE_ROOT_WARNING', 'YSNP_CONTAINER')
    env.merge!('PATH'=>"#{target}/bin:/usr/bin:/bin", 'LD_LIBRARY_PATH'=>"#{target}/lib",
               'LANG'=>'C.UTF-8', 'HOME'=>work, 'TMPDIR'=>work, 'DATA'=>work)
    probe = <<~'RUBY'
      require 'rbconfig'
      abort unless RUBY_VERSION == ARGV.fetch(0) && File.identical?(RbConfig.ruby, ARGV.fetch(1))
      prefix = File.realpath(File.dirname(File.dirname(ARGV.fetch(1))))
      abort unless File.realpath(RbConfig::CONFIG.fetch('rubylibdir')).start_with?("#{prefix}/")
      require 'bundler/setup'
      require './lib/app'
      require './lib/stream_relay'
      require 'puma'
      require 'fiddle'
      worker = PortalProcess.new(public_socket: File.join(ENV.fetch('DATA'), 'portal.sock'))
      begin
        abort unless worker.healthy?
      ensure
        worker.stop
      end
    RUBY
    system(env, ruby, '-e', probe, version, ruby, chdir: File.expand_path('..', __dir__),
           unsetenv_others: true, close_others: true, exception: true)
  end
end
