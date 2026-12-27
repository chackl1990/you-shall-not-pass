# frozen_string_literal: true

# Also runs before Bundler on container startup. Never use a path from the
# database or an extracted archive as a filesystem destination.
require 'digest/sha1'
require 'fileutils'
require 'json'
require 'tmpdir'
require_relative 'update_signature'

class UpdateFiles
  class Invalid < StandardError; end
  class LocalChange < StandardError; end
  SHA = /\A[0-9a-f]{40}\z/
  # The old image rejects this unknown top-level file. Requiring it here
  # also prevents an app-only rollback to a release that expects NGINX.
  REQUIRED = %w[.ruby-version .angie-oss Gemfile Gemfile.lock bin/start bin/init-data bin/healthcheck
                lib/app.rb lib/update_signature.rb lib/portal.rb public/tabler.min.css public/tabler.min.js views/layout.erb].freeze
  ROOTS = %w[bin catalog lib nginx providers public test views].freeze
  DIRECTORY = %r{\A#{Regexp.union(ROOTS)}(?:/[a-zA-Z0-9_][a-zA-Z0-9_.-]*)+\z}
  FILES = %w[.ruby-version .angie-oss Gemfile Gemfile.lock Tabler-LICENSE].freeze
  GENERATED = 'lib/portal_templates.rb'
  RECEIPT = '.ysnp-installed'
  MAX = 8 * 1024 * 1024

  def initialize(root = File.expand_path('..', __dir__), staging: nil)
    @staging = staging
    @root = root
    @next = File.join(root, '.ysnp-next')
    @installed = File.join(root, RECEIPT)
    @applying = File.join(@next, '.applying')
  end

  def pending
    return unless File.directory?(@next)
    raise Invalid if File.symlink?(@next)
    JSON.parse(File.read(File.join(@next, 'manifest.json')))
  end

  def installed
    File.file?(@installed) ? JSON.parse(File.read(@installed)) : {}
  end

  def skipped?
    Dir.children(@root).any? { |name| name.start_with?('.ysnp-skipped-') && File.directory?(File.join(@root, name)) }
  end

  def valid_path?(path)
    path.is_a?(String) && path.bytesize <= 240 && path != GENERATED &&
      (FILES.include?(path) || DIRECTORY.match?(path))
  end

  def validate(files)
    raise Invalid unless files.is_a?(Hash) && files.size <= 1500 && (REQUIRED - files.keys).empty?
    files.each do |path, sha|
      raise Invalid unless valid_path?(path) && SHA.match?(sha.to_s)
    end
    files
  end

  def manifest(tree)
    raise Invalid unless tree['truncated'] == false
    files = {}
    total = 0
    tree.fetch('tree').each do |entry|
      next if entry['type'] == 'tree' && entry['mode'] == '040000'
      size = entry['size']
      raise Invalid unless entry['type'] == 'blob' && %w[100644 100755].include?(entry['mode']) &&
                           size.is_a?(Integer) && size.between?(0, MAX) && (total += size) <= 32 * 1024 * 1024
      raise Invalid if files.key?(entry['path'])
      files[entry['path']] = entry['sha']
    end
    validate(files)
  end

  def location(dir, path)
    raise Invalid unless valid_path?(path)
    path.split('/').each do |part|
      dir = File.join(dir, part)
      raise Invalid if File.symlink?(dir)
    end
    dir
  end

  def digest(bytes)
    Digest::SHA1.hexdigest("blob #{bytes.bytesize}\0".b + bytes.b)
  end

  def matches?(dir, path, sha)
    file = location(dir, path)
    File.file?(file) && File.size(file) <= MAX && digest(File.binread(file)) == sha
  end

  def current?(files)
    files.all? { |path, sha| matches?(@root, path, sha) } &&
      (installed.fetch('files', {}).keys - files.keys).empty?
  end

  # Capture the local tree before downloading anything. A newer checkout can
  # add a file absent from both manifests, or preserve older timestamps.
  # Never walk the gem cache, staging directories or runtime data.
  def snapshot
    result = {}
    (FILES + [RECEIPT]).each do |name|
      hash = local_hash(File.join(@root, name))
      result[name] = hash if hash
    end
    ROOTS.each do |name|
      dir = File.join(@root, name)
      raise Invalid if File.symlink?(dir)
      scan(dir, name, result) if File.directory?(dir)
    end
    result
  end

  def scan(dir, prefix, result)
    Dir.each_child(dir) do |entry|
      name = "#{prefix}/#{entry}"
      next unless valid_path?(name) || name == GENERATED
      path = File.join(dir, entry)
      raise Invalid if File.symlink?(path)
      if File.directory?(path)
        scan(path, name, result) unless entry == '__pycache__'
      else
        result[name] = local_hash(path) || raise(Invalid)
      end
    end
  end

  def local_hash(path)
    stat = File.lstat(path)
    raise Invalid unless stat.file? && stat.size <= MAX
    digest(File.binread(path))
  rescue Errno::ENOENT
    nil
  end
  private :snapshot, :scan, :local_hash

  # The trixie tag can move to a newer patch without changing the Ruby ABI.
  def compatible_ruby?(version)
    return false unless version.match?(/\A\d+\.\d+\.\d+\z/)
    target = version.split('.').map(&:to_i)
    runtime = RUBY_VERSION.split('.').map(&:to_i)
    target.first(2) == runtime.first(2) && target.last <= runtime.last
  end

  def stage(sha, files, proof: nil)
    raise Invalid unless SHA.match?(sha) && !File.exist?(@next) && !File.symlink?(@next)
    validate(files)
    # Staging and activation both verify the independently signed SHA-256
    # list. No source file, including the verifier, can replace the key.
    strong = checked_signature(proof, sha, files)
    source = snapshot
    # A supervised worker can write only inside the private scratch directory.
    # Its parent publishes the result after the worker exits successfully.
    tmp = @staging || Dir.mktmpdir('.ysnp-download-', @root)
    begin
      files.each do |path, hash|
        target = location(tmp, path)
        FileUtils.mkdir_p(File.dirname(target))
        bytes = source[path] == hash ? File.binread(location(@root, path)) : yield(path)
        raise Invalid unless bytes.bytesize <= MAX && digest(bytes) == hash
        raise Invalid if strong && Digest::SHA256.hexdigest(bytes) != strong[path]
        File.binwrite(target, bytes)
      end
      raise Invalid unless compatible_ruby?(File.read(File.join(tmp,'.ruby-version')).strip)
      File.write(File.join(tmp, 'manifest.json'), JSON.generate('sha'=>sha, 'files'=>files, 'source'=>source, 'proof'=>proof))
      File.rename(tmp, @next) unless @staging
    ensure
      FileUtils.remove_entry(tmp) if !@staging && File.directory?(tmp)
    end
  end

  # Only an activation which already passed an exact preflight can resume
  # with a mixture of original and target bytes. Nothing else may change.
  def verify_source(source, plan)
    raise LocalChange unless source.is_a?(Hash)
    live = snapshot
    resumed = File.file?(@applying) && !File.symlink?(@applying)
    raise LocalChange if !resumed && live != source
    files = plan.fetch('files')
    if live[RECEIPT] != source[RECEIPT]
      # The last rename completed just before an interrupted cleanup.
      raise LocalChange unless resumed && live[RECEIPT] == digest(JSON.generate(plan)) &&
                               files.all? { |path, hash| live[path] == hash } && !live[GENERATED]
      return [live, []]
    end
    stale = installed.fetch('files', {}).keys - files.keys
    stale.each { |path| location(@root, path) }
    stale << GENERATED
    if resumed
      final = source.merge(files).except(*stale)
      (live.keys | source.keys).each do |name|
        raise LocalChange unless live[name] == source[name] || live[name] == final[name]
      end
    end
    [live, stale]
  end

  def set_aside
    saved = Dir.mktmpdir('.ysnp-skipped-', @root)
    File.rename(@next, saved)
    warn "Skipped prepared update. Local application files changed or the original file list or Angie runtime marker is unavailable. Saved under #{File.basename(saved)}."
    nil
  end
  private :verify_source, :set_aside

  # Check before stopping the running Ruby processes, and again at activation.
  def checked_signature(proof, sha, files)
    UpdateSignature.verify(proof, sha, files.keys)
  rescue UpdateSignature::Invalid
    raise Invalid, 'Application signature verification failed.'
  end

  def verify_pending(discard: true)
    plan = pending
    return unless plan
    # A full checkout may be copied over an older, still-pending update.
    # Preserve the old staging directory for review. Never resume a partial
    # installation on a different engine.
    files = plan.fetch('files')
    if files.is_a?(Hash) && !files.key?('.angie-oss') && !File.exist?(@applying)
      raise LocalChange
    end
    validate(files)
    raise Invalid unless SHA.match?(plan.fetch('sha'))
    raise LocalChange unless plan['source'].is_a?(Hash) || File.exist?(@applying)
    strong = checked_signature(plan['proof'], plan['sha'], files)
    source = plan.delete('source')
    live, stale = verify_source(source, plan)
    files.each do |path, hash|
      location(@root, path)
      raise Invalid unless matches?(@next, path, hash)
      raise Invalid if strong && Digest::SHA256.file(location(@next,path)).hexdigest != strong[path]
    end
    raise Invalid unless compatible_ruby?(File.read(File.join(@next, '.ruby-version')).strip)
    [plan, files, stale, live]
  rescue LocalChange
    set_aside if discard
  end

  # Keep the complete verified staging directory until all replacements are
  # done. Interrupted copies can be repeated before opening any listener.
  def activate
    plan, files, stale, live = verify_pending
    return unless plan
    File.open(@applying, 'wx', 0o600).close unless File.file?(@applying)
    files.each do |path, hash|
      next if live[path] == hash
      target = location(@root, path)
      FileUtils.mkdir_p(File.dirname(target))
      swap = File.join(@next, '.swap')
      FileUtils.rm_f(swap)
      FileUtils.copy_file(location(@next, path), swap)
      raise LocalChange unless local_hash(target) == live[path]
      File.rename(swap, target)
    end
    stale.each do |path|
      next unless live.key?(path)
      target = path == GENERATED ? File.join(@root, GENERATED) : location(@root, path)
      raise LocalChange unless local_hash(target) == live[path]
      File.unlink(target)
    end
    FileUtils.rm_f(File.join(@next, '.revision'))
    File.write(File.join(@next, '.revision'), JSON.generate(plan), mode: 'wx')
    raise LocalChange unless local_hash(@installed) == live[RECEIPT]
    File.rename(File.join(@next, '.revision'), @installed)
    done = Dir.mktmpdir('.ysnp-applied-', @root)
    File.rename(@next, done)
    FileUtils.remove_entry(done)
  rescue LocalChange
    set_aside
  end
end

UpdateFiles.new.activate if $PROGRAM_NAME == __FILE__
