# frozen_string_literal: true

require_relative 'update_job'

# This file is loaded only in a short-lived process, never in the
# supervisor. Apply the profile before loading HTTP clients or build tools.
module UpdateWorker
  extend self
  SYSTEM = %w[/usr /bin /sbin /opt/ysnp/ruby /etc/ssl/certs /etc/ssl/openssl.cnf
              /etc/localtime /dev/urandom /dev/random /etc/passwd /etc/group].freeze
  APT = %w[/opt/ysnp/nginx /etc/apt/keyrings/angie-signing.gpg
           /var/lib/dpkg /etc/dpkg /etc/debian_version /etc/os-release].freeze

  def rules(command, work, target)
    patch = UpdateJob::PATCH.match(command)
    build = patch && patch[2] != 'check'
    # Installer scratch is private. Nothing may write the active application,
    # active runtime, persistent data or cache shared by other jobs.
    system = Isolation::NETWORK + SYSTEM
    system += APT if patch && patch[1] == 'nginx'
    read = Isolation::READ
    read |= Isolation::EXEC if build || (patch && patch[1] == 'nginx')
    paths = system.uniq.filter_map { |path| [path, read] if File.exist?(path) }
    token = '/run/secrets/ysnp_github_token'
    paths << [token, Isolation::READ_FILE] if !patch && File.file?(token) && !File.symlink?(token)
    if !patch || command == 'patch-ruby-build'
      # Source hashing and the Ruby preflight use the application tree.
      paths << [UpdateJob::APP, Isolation::READ]
      signing_key = '/etc/ysnp-update-signing.pub'
      paths << [signing_key, Isolation::READ_FILE] if File.file?(signing_key)
    else
      paths << ["#{UpdateJob::APP}/lib/runtime_patch.rb", Isolation::READ_FILE]
      helper = patch[1] == 'nginx' ? 'bin/build-patch' : 'lib/ruby_registry.rb'
      paths << [File.join(UpdateJob::APP, helper), Isolation::READ_FILE]
    end
    paths << ['/dev/null', Isolation::READ_FILE | Isolation::WRITE | Isolation::TRUNCATE]
    mask = Isolation::FS_MASK & ~((1 << 6) | (1 << 10) | (1 << 11))
    mask &= ~(1 << 9) unless build && patch[1] == 'ruby' # preflight portal socket
    mask &= ~Isolation::EXEC unless build
    mask &= ~(1 << 12) unless patch # no symlinks in application downloads
    [work, target].compact.each do |path|
      raise ArgumentError unless path == File.realpath(path) && File.directory?(path)
      paths << [path, mask]
    end
    paths
  end

  def run(command, work = nil, target = nil)
    File.umask(0o077)
    stage = UpdateJob::STAGE.match(command)
    patch = UpdateJob::PATCH.match(command)
    raise ArgumentError unless stage || patch
    report = IO.for_fd(3, 'w')
    Isolation.drop_caps!(:updater)
    isolated = ENV.fetch('YSNP_REQUIRE_ISOLATION') == '1'
    if isolated
      raise 'Update isolation failed' unless Isolation.apply_profile!(:updater, rules(command, work, target))
    elsif ENV.fetch('YSNP_LANDLOCK_MODE') == 'strict'
      raise 'Update isolation required'
    end
    report.write(isolated ? '1' : '0')
    report.flush
    if stage
      download(stage[1], work, main: stage[2] == 'main', report: report)
    else
      report.close
      prepare(patch[1], patch[2], work, target)
    end
  end

  def download(sha, work, main: false, report: nil)
    require_relative 'updates'
    github = GithubUpdates.new
    Timeout.timeout(300) do
      files = UpdateFiles.new(staging: work)
      manifest = files.manifest(github.tested_tree(sha))
      if main && UpdateSignature.unsigned_main?
        raise UpdateFiles::Invalid unless github.reference('main', nil).last == sha
      end
      github.download(files, sha, manifest, main: main)
    end
  rescue UpdateFiles::Invalid
    exit 11
  ensure
    report.write(github.report.to_s) if report && github
    report&.close
  end

  def prepare(component, action, work, target)
    require 'rubygems' if component == 'ruby' && action == 'build'
    require_relative 'runtime_patch'
    RuntimePatch.new(component, force: action == 'force').prepare(work, target)
  rescue RuntimePatch::Current
    exit 10
  end
end
