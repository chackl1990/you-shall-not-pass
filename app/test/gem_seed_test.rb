# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/gem_seed'

class GemSeedTest < Minitest::Test
  def setup
    @app = Dir.mktmpdir
    @seed = File.join(@app, 'image')
    @home = File.join(@app, 'gems')
    FileUtils.mkdir_p(["#{@seed}/extensions", "#{@home}/.home"])
    File.write("#{@home}/.install.lock", '')
    File.write("#{@seed}/extensions/native.so", 'original')
    %w[Gemfile Gemfile.lock].each { |name| File.write(File.join(@app, name), name) }
    File.write(File.join(@seed, GemSeed::STAMP), GemSeed.signature(@app))
  end

  def teardown
    FileUtils.remove_entry(@app)
  end

  def restore
    GemSeed.restore(@home, seed: @seed, app: @app)
  end

  def test_cold_boot_copies_once_without_linking_back_to_image
    assert restore
    path = "#{@home}/extensions/native.so"
    assert_equal 'original', File.read(path)
    File.write(path, 'updated')
    refute restore
    assert_equal 'updated', File.read(path)
    assert_equal 'original', File.read("#{@seed}/extensions/native.so")
  end

  def test_missing_or_incompatible_image
    stamp = File.join(@seed, GemSeed::STAMP)
    %w[Gemfile Gemfile.lock].each do |name|
      File.write(File.join(@app, name), 'changed')
      refute restore
      File.write(File.join(@app, name), name)
    end
    File.write(stamp, 'other platform')
    refute restore
    File.unlink(stamp)
    refute restore
    refute File.exist?("#{@home}/extensions")
  end

  def test_refuse_symlink_before_copying
    File.symlink(@seed, "#{@home}/extensions")
    assert_raises(RuntimeError) { restore }
  end

  def test_repair_incomplete_cache_alongside_pending_update
    Dir.mkdir("#{@home}/.runtime")
    pending = "#{@home}/.runtime/pending.lock"
    File.write(pending, 'individual update')
    %w[gems specifications extensions/linux/4.0.0 bin].each do |dir|
      FileUtils.mkdir_p(["#{@home}/#{dir}", "#{@seed}/#{dir}"])
    end
    File.write("#{@home}/bin/bundle", 'local')
    File.write("#{@seed}/bin/bundle", 'image')
    %w[gems/puma-7 extensions/linux/4.0.0/puma-7].each do |dir|
      FileUtils.mkdir_p("#{@seed}/#{dir}")
      File.write("#{@seed}/#{dir}/payload", 'image')
    end
    File.write("#{@seed}/specifications/puma-7.gemspec", 'locked')
    File.write("#{@home}/specifications/puma-8.gemspec", 'newer')
    assert restore
    assert_equal 'individual update', File.read(pending)
    assert_equal 'local', File.read("#{@home}/bin/bundle")
    assert_equal 'newer', File.read("#{@home}/specifications/puma-8.gemspec")
    assert_equal 'locked', File.read("#{@home}/specifications/puma-7.gemspec")
    assert_equal 'image', File.read("#{@home}/extensions/linux/4.0.0/puma-7/payload")
    assert_equal 'image', File.read("#{@home}/gems/puma-7/payload")
    refute restore
  end

  def test_nested_symlink_cannot_redirect_native_extensions
    FileUtils.mkdir_p(["#{@seed}/extensions/linux/4.0.0", "#{@home}/extensions"])
    File.symlink(@app, "#{@home}/extensions/linux")
    assert_raises(RuntimeError) { restore }
    refute File.exist?("#{@app}/4.0.0")
  end
end
