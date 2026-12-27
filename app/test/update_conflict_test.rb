# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../lib/update_files'
require_relative 'signature_fixture'

class UpdateConflictTest < Minitest::Test
  include SignatureFixture
  SHA = 'b' * 40

  def setup
    @root = Dir.mktmpdir('update-conflict')
    @files = UpdateFiles.new(@root)
    original = UpdateFiles::REQUIRED.to_h { |name| [name, name == '.ruby-version' ? RUBY_VERSION : "old #{name}"] }
    original['views/editor.erb'] = 'old settings'
    original['lib/obsolete.rb'] = 'old helper'
    original.each { |name, bytes| write(name, bytes) }
    write('.ysnp-installed', JSON.generate('sha'=>'a' * 40, 'files'=>original.transform_values { |s| @files.digest(s) }))
    write('lib/portal_templates.rb', 'compiled')
    write('gems/cache/keep', 'dependency cache')
    @target = original.except('lib/obsolete.rb').merge('Gemfile'=>'staged dependencies',
      'views/editor.erb'=>'staged settings', 'lib/new.rb'=>'staged helper')
    @manifest = @target.transform_values { |s| @files.digest(s) }
    @proof = signed_proof(SHA,@target)
  end

  def teardown
    FileUtils.remove_entry(@root)
  end

  def write(name, bytes)
    path = File.join(@root, name)
    FileUtils.mkdir_p(File.dirname(path))
    File.binwrite(path, bytes)
    path
  end

  def stage
    @files.stage(SHA, @manifest, proof:@proof) { |path| @target.fetch(path) }
  end

  def live_files
    Dir.glob('**/*', File::FNM_DOTMATCH, base: @root).each_with_object({}) do |name, result|
      next if name.start_with?('.ysnp-next/', '.ysnp-skipped-')
      path = File.join(@root, name)
      result[name] = File.binread(path) if File.file?(path)
    end
  end

  def assert_skipped
    before = live_files
    _, warning = capture_io { UpdateFiles.new(@root).activate }
    assert_equal before, live_files
    refute_empty warning
    assert_nil @files.pending
    skipped = Dir.glob(File.join(@root, '.ysnp-skipped-*'))
    assert_equal 1, skipped.length
    assert_equal 'staged settings', File.read(File.join(skipped.first, 'views/editor.erb'))
    UpdateFiles.new(@root).activate
    assert_equal before, live_files
  end

  def test_old_engine_update_cannot_be_staged_or_replayed_on_angie
    old = @manifest.except('.angie-oss')
    assert_raises(UpdateFiles::Invalid) { @files.stage(SHA, old) { flunk 'downloaded incompatible files' } }
    assert_nil @files.pending
    stage
    plan = @files.pending
    plan['files'].delete('.angie-oss')
    write('.ysnp-next/manifest.json', JSON.generate(plan))
    assert_skipped
  end

  def test_manual_copy_wins_even_with_preserved_timestamps_and_matching_files
    stage
    @files.verify_pending # Simulate the GUI's pre-restart check.
    write('Gemfile', @target.fetch('Gemfile'))
    editor = write('views/editor.erb', 'newer settings with Security tab')
    File.utime(1, 1, editor)
    assert_skipped
  end

  def test_new_view_outside_the_target_manifest_prevents_mixing_versions
    stage
    write('views/security.erb', 'new manual view')
    assert_skipped
  end

  def test_manual_copy_during_download_is_detected_before_activation
    @files.stage(SHA, @manifest, proof:@proof) do |name|
      write('views/editor.erb', 'manual release copied during download') if name == 'Gemfile'
      @target.fetch(name)
    end
    assert_equal 'manual release copied during download', File.read(File.join(@root, 'views/editor.erb'))
    assert_skipped
  end

  def test_a_matching_file_alone_is_not_proof_of_interrupted_activation
    stage
    write('Gemfile', @target.fetch('Gemfile'))
    assert_skipped
  end

  def test_deleted_managed_file_is_not_restored
    stage
    File.unlink(File.join(@root, 'lib/portal.rb'))
    assert_skipped
  end

  def test_modified_obsolete_file_is_not_removed
    stage
    write('lib/obsolete.rb', 'updated manually')
    assert_skipped
  end

  def test_legacy_update_without_a_snapshot_is_set_aside
    @target.each { |name, bytes| write(".ysnp-next/#{name}", bytes) }
    write('.ysnp-next/manifest.json', JSON.generate('sha'=>SHA, 'files'=>@manifest))
    assert_skipped
  end

  def test_gem_changes_and_timestamp_only_changes_do_not_block_updates
    stage
    write('gems/cache/keep', 'refreshed')
    File.utime(1, 1, File.join(@root, 'views/editor.erb'))
    @files.activate
    assert_nil @files.pending
    assert @files.current?(@manifest)
    assert_equal SHA, @files.installed['sha']
    assert_equal 'refreshed', File.read(File.join(@root, 'gems/cache/keep'))
    refute File.exist?(File.join(@root, 'lib/obsolete.rb'))
  end

  def interrupt_activation
    stage
    rename = File.method(:rename)
    fail_once = lambda do |from, to|
      raise IOError, 'interrupted swap' if to == File.join(@root, 'views/editor.erb')
      rename.call(from, to)
    end
    File.stub(:rename, fail_once) { assert_raises(IOError) { @files.activate } }
    assert_equal 'staged dependencies', File.read(File.join(@root, 'Gemfile'))
    assert_equal 'old settings', File.read(File.join(@root, 'views/editor.erb'))
  end

  def test_interrupted_activation_resumes_after_a_process_restart
    interrupt_activation
    UpdateFiles.new(@root).activate
    assert @files.current?(@manifest)
    assert_nil @files.pending
    assert_equal SHA, @files.installed['sha']
    refute File.exist?(File.join(@root, 'lib/obsolete.rb'))
  end

  def test_manual_copy_after_interruption_stops_replay
    interrupt_activation
    write('views/editor.erb', 'manual release copied during recovery')
    assert_skipped
  end
end
