# frozen_string_literal: true

require 'digest'
require 'fileutils'

module GemSeed
  extend self
  ROOT = '/opt/ysnp/gems'
  STAMP = '.ysnp-seed'

  def signature(app = Dir.pwd)
    Digest::SHA256.hexdigest([RUBY_DESCRIPTION, RUBY_PLATFORM,
                              File.binread(File.join(app, 'Gemfile')),
                              File.binread(File.join(app, 'Gemfile.lock'))].join("\0"))
  end

  # Only descend through RubyGems container directories. A version directory
  # is a unit, never patch files inside one or replace an existing executable.
  DEPTH = {'bin'=>1, 'gems'=>1, 'build_info'=>1, 'plugins'=>1,
           'extensions'=>3, 'specifications'=>1}.freeze

  def missing(source, target, depth, copies)
    raise 'Invalid gem cache symlink' if File.symlink?(target)
    unless File.exist?(target)
      copies << [source, target]
      return
    end
    return if depth.zero? || !File.directory?(source)
    raise 'Invalid gem cache directory' unless File.directory?(target)

    Dir.each_child(source) do |entry|
      missing(File.join(source, entry), File.join(target, entry), depth - 1, copies)
    end
  end
  private :missing

  # Under .install.lock, before loading RubyGems. Leave .runtime and all
  # active or staged package versions alone, even after an interrupted boot.
  def restore(home, seed: ROOT, app: Dir.pwd)
    stamp = File.join(seed, STAMP)
    unless File.file?(stamp)
      puts 'No prebuilt gem bundle in this image. Checking local gems.'
      return false
    end
    unless File.binread(stamp) == signature(app)
      puts 'Image gems do not match this Ruby build, platform or dependency files. Checking local gems.'
      return false
    end

    copies = []
    DEPTH.each do |name, depth|
      source = File.join(seed, name)
      missing(source, File.join(home, name), depth, copies) if File.directory?(source)
    end
    return false if copies.empty?

    require 'tmpdir'
    Dir.mktmpdir('.seed-', home) do |staging|
      copies.each_with_index do |(source, target), index|
        path = File.join(staging, index.to_s)
        FileUtils.cp_r(source, path)
        File.rename(path, target)
      end
    end
    true
  end
end
