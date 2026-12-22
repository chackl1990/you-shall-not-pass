# frozen_string_literal: true

# Bundler resolves the lock in the installer. Keep its load order, including
# native extensions, without importing Bundler into the running application.
module GemPaths
  extend self
  CHILDREN = %w[fiddle json].freeze

  def capture
    specs = Gem.loaded_specs.reject { |name, _| name == 'bundler' }
    paths = $LOAD_PATH & specs.values.flat_map(&:full_require_paths)
    entries = {'management'=>paths}
    CHILDREN.each { |name| entries[name] = specs.fetch(name).full_require_paths }
    entries.flat_map do |name, dirs|
      dirs.map do |path|
        raise 'Invalid gem path' unless path.start_with?('/') && !path.match?(/[\t\r\n]/)
        "#{name}\t#{path}\n"
      end
    end.join
  end

  def activate(file)
    groups = {}
    File.foreach(file, chomp: true) do |line|
      name, path = line.split("\t", 2)
      raise 'Invalid gem manifest' unless path&.start_with?('/') && !path.include?("\0")
      (groups[name] ||= []) << path
    end
    @children = CHILDREN.to_h { |name| [name, groups.fetch(name).freeze] }
    $LOAD_PATH.unshift(*groups.fetch('management'))
    # nio4r and rqrcode use RubyGems APIs even with explicit paths.
    require 'rubygems'
  end

  def child(name)
    @children ? @children.fetch(name) : Gem.loaded_specs.fetch(name).full_require_paths
  end

  def subprocess_env
    defined?(Bundler) ? Bundler.unbundled_env : ENV.to_h
  end
end
