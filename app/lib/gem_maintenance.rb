# frozen_string_literal: true

require 'fileutils'
require 'digest'
require 'json'
require 'rubygems/uninstaller'

# bin/prepare-gems holds the exclusive installation lock.
class GemMaintenance
  def initialize(home, bundle, version)
    @home, @bundle, @version = home, bundle, version
    @dir = File.join(home, '.runtime')
    @checkout = File.expand_path('Gemfile')
    @active = File.join(@dir, 'Gemfile')
    @candidate = File.join(@dir, 'candidate')
  end

  def run
    raise 'Invalid gem cache' unless File.realpath(@home) == File.expand_path(@home)
    FileUtils.mkdir_p(@dir)
    signature = Digest::SHA256.hexdigest(File.binread('Gemfile') + "\0" + File.binread('Gemfile.lock'))
    stamp = File.join(@dir, 'source')
    if !File.file?(@active) || !File.file?(stamp) || File.read(stamp) != signature || !File.file?("#{@active}.lock")
      FileUtils.cp('Gemfile', @active)
      replace('Gemfile.lock', "#{@active}.lock")
      File.write(stamp, signature)
    end
    result = 'Using cached dependencies'
    if ENV['YSNP_DISABLE_GEM_UPDATE'] != '1'
      FileUtils.cp(@active, @candidate)
      FileUtils.cp("#{@active}.lock", "#{@candidate}.lock")
      puts 'Checking for compatible gem updates'
      if command(@candidate, 'update', '--all', '--jobs', '1', '--retry', '0', frozen: false) && usable?(@candidate)
        replace("#{@candidate}.lock", "#{@active}.lock")
        result = 'Compatible gem updates checked'
      else
        warn 'Gem update failed. Checking the previous runtime lock.'
        result = 'Update failed. Using the previous lock'
      end
    end

    # A docker exec or an older entrypoint may run Bundler from /app
    # without inheriting the service's BUNDLE_GEMFILE. Repair both locks,
    # including caches pruned by an earlier release.
    runtime = ensure_bundle(@active)
    same = FileUtils.compare_file("#{@active}.lock", "#{@checkout}.lock")
    checkout = same ? runtime : ensure_bundle(@checkout)
    if !runtime && checkout
      replace("#{@checkout}.lock", "#{@active}.lock")
      runtime = checkout
      result = 'Runtime lock unavailable. Using the checkout lock'
    end
    abort 'No working application bundle. Check network access and the gem cache.' unless runtime

    if checkout
      removed = clean(runtime | checkout)
      result += ". Removed #{removed} unused gem versions."
    else
      warn 'Checkout dependencies unavailable. Keeping the working runtime and skipping cleanup.'
      result += '. Checkout repair pending. Cleanup skipped.'
    end
    File.write(File.join(@dir, 'status'), result)
  ensure
    FileUtils.rm_f([@candidate, "#{@candidate}.lock"])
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
    puts "Restoring locked gems for #{file}"
    return unless command(file, 'install', '--jobs', '1', '--retry', '1')
    usable?(file)
  end

  def usable?(file)
    return unless command(file, 'check')
    manifest = File.join(@dir, 'keep.json')
    FileUtils.rm_f(manifest)
    ok = command(file, 'exec', 'ruby', '-e', <<~'RUBY', manifest)
      require './lib/app'
      require './nginx/relay'
      require 'puma'
      require 'fiddle'
      File.write(ARGV.fetch(0), JSON.generate(Bundler.load.specs.map(&:full_name)))
    RUBY
    JSON.parse(File.read(manifest)) if ok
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
