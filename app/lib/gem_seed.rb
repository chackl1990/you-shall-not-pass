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

  # Under .install.lock, before loading RubyGems. Never merge into a live tree.
  def restore(home, seed: ROOT, app: Dir.pwd)
    return false unless (Dir.children(home) - %w[.install.lock .home .tmp]).empty?
    stamp = File.join(seed, STAMP)
    return false unless File.file?(stamp) && File.binread(stamp) == signature(app)

    staging = File.join(home, ".seed-#{Process.pid}")
    Dir.mkdir(staging, 0o700)
    begin
      entries = Dir.children(seed) - [STAMP]
      entries.each { |name| FileUtils.cp_r(File.join(seed, name), staging) }
      entries.each { |name| File.rename(File.join(staging, name), File.join(home, name)) }
    ensure
      FileUtils.remove_entry(staging)
    end
    true
  end
end
