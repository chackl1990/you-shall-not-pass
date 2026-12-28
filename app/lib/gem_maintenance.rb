# frozen_string_literal: true

require 'fileutils'
require 'digest'
require 'json'
require 'rubygems/uninstaller'

# bin/prepare-gems holds the exclusive installation lock.
class GemMaintenance
  Bundle = Struct.new(:names, :paths)

  def initialize(home, bundle, version, blocked: false)
    @blocked = blocked
    @home, @bundle, @version = home, bundle, version
    @dir = File.join(home, '.runtime')
    @checkout = File.expand_path('Gemfile')
    @active = File.join(@dir, 'Gemfile')
    @candidate = File.join(@dir, 'candidate')
    @available = File.join(@dir, 'available.json')
    @pending = File.join(@dir, 'pending.lock')
    @status = File.join(@dir, 'status')
  end

  def run(update: false, check: false, name: nil)
    abort 'Gem installation blocked by Landlock policy.' if @blocked && update
    raise 'Invalid gem cache' unless File.realpath(@home) == File.expand_path(@home)
    FileUtils.mkdir_p(@dir)
    raise 'Invalid gem runtime directory' if File.symlink?(@dir)
    signature = Digest::SHA256.hexdigest(File.binread('Gemfile') + "\0" + File.binread('Gemfile.lock'))
    stamp = File.join(@dir, 'source')
    if !File.file?(@active) || !File.file?(stamp) || File.read(stamp) != signature || !File.file?("#{@active}.lock")
      abort 'Application dependencies changed. Restart Ruby before updating gems.' if update || check
      FileUtils.rm_f([@pending, @available])
      FileUtils.cp('Gemfile', @active)
      replace('Gemfile.lock', "#{@active}.lock")
      File.write(stamp, signature)
    end
    begin
      return check_versions if check
      update ? stage(name) : boot
    ensure
      FileUtils.rm_f([@candidate, "#{@candidate}.lock"])
    end
  end

  def versions(path)
    require 'bundler'
    specs = Bundler::LockfileParser.new(File.read("#{path}.lock")).specs
    specs.group_by(&:name).transform_values { |group| group.map { |spec| spec.version.to_s }.uniq.sort.join(', ') }
  end

  # Resolve against a disposable lock. No install, exec, pruning or promotion.
  def check_versions
    puts 'Checking for gem updates only. No packages will be installed.'
    FileUtils.cp(@active, @candidate)
    FileUtils.cp("#{@active}.lock", "#{@candidate}.lock")
    unless command(@candidate, 'lock', '--update', frozen: false)
      File.write(@status, 'Gem check failed. Running dependencies unchanged.')
      abort 'Could not resolve available gem versions.'
    end
    current, proposed = versions(@active), versions(@candidate)
    changes = (current.keys | proposed.keys).sort.filter_map do |name|
      [name, current[name], proposed[name]] if current[name] != proposed[name]
    end
    File.write("#{@available}.new", JSON.generate(changes))
    File.rename("#{@available}.new", @available)
    File.write(@status, changes.empty? ? 'Compatible gems are up to date.' : 'Gem changes available. Nothing installed.')
  end

  # Live Ruby processes may still lazily require files from the active set.
  # Without isolation do not resolve a new bundle, evaluate downloaded gem
  # specifications or fetch packages. Report registry metadata only.
  def check_metadata
    require 'net/http'
    require 'timeout'
    current = versions(@active)
    http = Net::HTTP.new('rubygems.org', 443, nil)
    http.use_ssl = true
    http.open_timeout = http.read_timeout = 6
    changes = []
    Timeout.timeout(90) do
      http.start do
        current.each do |name, installed|
          next unless name.match?(/\A[a-zA-Z0-9_.-]+\z/)
          latest = latest_version(http, name)
          next unless latest && installed.split(', ').all? { |v| Gem::Version.new(v) < Gem::Version.new(latest) }
          changes << [name, installed, latest]
        end
      end
    end
    File.write("#{@available}.new", JSON.generate(changes))
    File.rename("#{@available}.new", @available)
    File.write(@status, 'Registry metadata only. Compatibility has not been checked.')
  rescue StandardError
    File.write(@status, 'Could not check registry metadata. No changes made.')
    abort 'Gem metadata check failed.'
  end

  def latest_version(http, name)
    body = +''
    http.get("/api/v1/versions/#{name}/latest.json") do |chunk|
      raise IOError if body.bytesize + chunk.bytesize > 4096
      body << chunk
    end.value
    version = JSON.parse(body).fetch('version')
    raise IOError unless version.is_a?(String) && version.bytesize <= 100 && Gem::Version.correct?(version)
    version
  end

  # Only install additions here. Never prune gems or swap their lock in use.
  def stage(name = nil)
    if name
      abort 'Unknown gem' unless /\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}\z/.match?(name) && versions(@active).key?(name)
      abort 'Restart Ruby before another update' if File.exist?(@pending)
    end
    selection = name ? [name, '--conservative'] : ['--all']
    FileUtils.cp(@active, @candidate)
    FileUtils.cp("#{@active}.lock", "#{@candidate}.lock")
    puts 'Checking for compatible gem updates'
    unless command(@candidate, 'update', *selection, '--jobs', '1', '--retry', '0', frozen: false) &&
           (specs = usable?(@candidate))
      message = 'Gem update failed. Running dependencies unchanged.'
      File.write(@status, message)
      abort message
    end
    if name && versions(@candidate)[name] == versions(@active)[name]
      File.write(@status, "No separate compatible update for #{name}. Running dependencies unchanged.")
      return
    end
    FileUtils.rm_f(@available)
    # Bundler may rewrite metadata without changing this platform's gem set.
    if FileUtils.compare_file("#{@candidate}.lock", "#{@active}.lock") || specs.names.sort == usable?(@active)&.names&.sort
      FileUtils.rm_f(@pending)
      File.write(@status, 'Compatible gems are up to date.')
    else
      File.rename("#{@candidate}.lock", @pending)
      File.write(@status, 'Gem updates ready. Restart Ruby to activate them.')
    end
  end

  def boot
    result = 'Using cached dependencies'
    if !@blocked && File.file?(@pending)
      FileUtils.cp(@active, @candidate)
      FileUtils.cp(@pending, "#{@candidate}.lock")
      runtime = usable?(@candidate)
      if runtime
        File.rename(@pending, "#{@active}.lock")
        result = 'Gem updates activated'
      else
        FileUtils.rm_f(@pending)
        warn 'Staged gems failed validation. Keeping the previous runtime lock.'
        result = 'Gem activation failed. Using the previous lock'
      end
    end

    # A docker exec or an older entrypoint may run Bundler from /app
    # without inheriting the service's BUNDLE_GEMFILE. Repair both locks,
    # including caches pruned by an earlier release.
    runtime ||= ensure_bundle(@active)
    same = FileUtils.compare_file("#{@active}.lock", "#{@checkout}.lock")
    checkout = same ? runtime : ensure_bundle(@checkout)
    if !runtime && checkout
      replace("#{@checkout}.lock", "#{@active}.lock")
      runtime = checkout
      result = 'Runtime lock unavailable. Using the checkout lock'
    end
    abort 'No working application bundle. Check network access and the gem cache.' unless runtime

    publish_paths(runtime)
    if checkout
      removed = clean(runtime.names | checkout.names)
      result += ". Removed #{removed} unused gem versions."
    else
      warn 'Checkout dependencies unavailable. Keeping the working runtime and skipping cleanup.'
      result += '. Checkout repair pending. Cleanup skipped.'
    end
    File.write(@status, result)
  end

  def publish_paths(runtime)
    path = File.join(@dir, 'load-paths')
    content = runtime.paths
    return if File.file?(path) && File.binread(path) == content
    File.binwrite("#{path}.new", content)
    File.rename("#{path}.new", path)
  end

  def replace(source, target)
    FileUtils.cp(source, "#{target}.new")
    File.rename("#{target}.new", target)
  end

  def command(file, *args, frozen: true)
    env = {'BUNDLE_GEMFILE'=>file, 'BUNDLE_FROZEN'=>frozen.to_s, 'BUNDLE_TIMEOUT'=>'6',
           'BUNDLE_RETRY'=>'0', 'BUNDLE_CLEAN'=>'false'}
    system(env, *@bundle, *args)
  end

  def ensure_bundle(file)
    specs = usable?(file)
    return specs if specs
    if @blocked
      warn 'Missing locked gems. Protected mode blocks installation without Landlock. Review YSNP_LANDLOCK_MODE on the Docker host.'
      return
    end
    puts "Restoring locked gems for #{file}"
    return unless command(file, 'install', '--jobs', '1', '--retry', '1')
    usable?(file)
  end

  def usable?(file)
    return unless command(file, 'check')
    manifest = File.join(@dir, 'keep.json')
    FileUtils.rm_f(manifest)
    ok = command(file, 'exec', 'ruby', '-e', <<~'RUBY', manifest)
      require 'json'
      require './lib/gem_paths'
      File.write(ARGV.fetch(0), JSON.generate([Bundler.load.specs.map(&:full_name), GemPaths.capture]))
    RUBY
    return unless ok
    specs, paths = JSON.parse(File.read(manifest))
    probe = File.join(@dir, 'probe.paths')
    File.binwrite(probe, paths)
    # Exercise the same interpreter flags and load paths before promoting a lock.
    code = <<~'RUBY'
      require './lib/gem_paths'
      GemPaths.activate(ARGV.fetch(0))
      require './lib/app'
      require './lib/relay_process'
      require './lib/stream_relay'
      require 'puma'
      require 'nio'
      require 'fiddle'
      abort 'Unexpected Bundler activation' if defined?(Bundler)
    RUBY
    return unless system(RbConfig.ruby, '--disable=all', '-e', code, probe)
    Bundle.new(specs, paths)
  ensure
    FileUtils.rm_f(manifest) if manifest
    FileUtils.rm_f(probe) if probe
  end

  # bundle clean --force with system gems enabled could delete image gems.
  def clean(keep)
    raise 'Invalid gem cache' unless File.realpath(@home) == File.expand_path(@home)
    keep << "bundler-#{@version}"
    removed = 0
    Dir.glob(File.join(@home, 'specifications', '*.gemspec')).each do |path|
      next if keep.include?(File.basename(path, '.gemspec')) || File.symlink?(path)
      spec = Gem::Specification.load(path)
      next unless spec && spec.base_dir == @home && !spec.default_gem?
      next unless File.basename(path) == "#{spec.full_name}.gemspec"
      Gem::Uninstaller.new(spec.name, install_dir: @home, ignore: true, executables: true).uninstall_gem(spec)
      removed += 1
    end
    removed
  end
end
