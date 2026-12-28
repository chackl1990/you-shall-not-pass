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

  def test_no_merge_into_pending_update_or_symlink
    File.symlink(@seed, "#{@home}/extensions")
    refute restore
    File.unlink("#{@home}/extensions")
    Dir.mkdir("#{@home}/.runtime")
    pending = "#{@home}/.runtime/pending.lock"
    File.write(pending, 'individual update')
    refute restore
    assert_equal 'individual update', File.read(pending)
    refute File.exist?("#{@home}/extensions")
  end
end
