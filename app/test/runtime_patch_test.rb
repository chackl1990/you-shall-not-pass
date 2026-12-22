# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../lib/runtime_patch'
require_relative '../lib/ruby_registry'
require_relative '../lib/ruby_layer'

class RuntimePatchTest < Minitest::Test
  def setup
    # The container mounts /tmp with noexec. The real patch runs under /opt.
    @root = Dir.mktmpdir('patch-test-', File.realpath(__dir__))
    @patch = Class.new(RuntimePatch).tap { |k| k.const_set(:ROOT, @root) }.new('ruby')
    series, _, patch = RUBY_VERSION.rpartition('.')
    @newer = "#{series}.#{patch.to_i + 1}"
    @registry = RubyRegistry.new
  end

  def teardown
    FileUtils.remove_entry(@root)
  end

  def test_failed_or_unnecessary_update_leaves_no_staging_files
    RubyRegistry.stub(:new, @registry) do
      @registry.stub(:fetch, ->(*) { raise RubyRegistry::Current }) do
        assert_raises(RuntimePatch::Current) { @patch.build }
      end
      [RUBY_VERSION, '90.1.1', @newer].each do |version|
        @registry.stub(:fetch, ->(*) { version }) { assert_raises(IOError) { @patch.build } }
      end
    end
    assert_empty Dir.children(@root)
  end

  def prepare(exit_code)
    download = lambda do |work, &extract|
      extract.call(File.join(work, 'layer'))
      @newer
    end
    install = lambda do |archive, target|
      Dir.mkdir(File.join(target, 'bin'))
      path = File.join(target, 'bin/ruby')
      File.write(path, <<~SH)
        #!/bin/sh
        set -eu
        test "$1" = "-e"
        test "$3" = "#{@newer}"
        test "$4" = "#{path}"
        test "$LD_LIBRARY_PATH" = "#{target}/lib"
        test "$DATA" = "#{File.dirname(archive)}"
        test -z "${YSNP_TEST_SECRET:-}"
        exit #{exit_code}
      SH
      File.chmod(0o700, path)
    end
    ENV['YSNP_TEST_SECRET'] = 'fixture'
    RubyRegistry.stub(:new, @registry) do
      @registry.stub(:fetch, download) do
        RubyLayer.stub(:extract, install) { @patch.build }
      end
    end
  ensure
    ENV.delete('YSNP_TEST_SECRET')
  end

  def test_preflight_is_isolated_and_only_success_can_stage_a_restart
    assert_raises(RuntimeError) { prepare(1) }
    assert_empty Dir.children(@root)
    assert prepare(0)
    assert File.symlink?(File.join(@root, 'ruby.next'))
    refute File.exist?(File.join(@root, 'ruby'))
    assert File.executable?(File.join(@root, 'ruby.next/bin/ruby'))
    assert_equal 2, Dir.children(@root).size
  end

  def test_container_preflight_with_the_installed_ruby_and_real_renderer
    return unless ENV['YSNP_CONTAINER'] == '1' && RbConfig.ruby == '/usr/local/bin/ruby'
    assert @patch.send(:preflight, '/usr/local', RUBY_VERSION, @root)
  end
end
