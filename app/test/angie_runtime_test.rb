# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/runtime_patch'
require_relative '../lib/nginx_isolation'
load File.expand_path('../bin/healthcheck', __dir__)

class AngieRuntimeTest < Minitest::Test
  def process(root, pid, parent, *arguments)
    dir = File.join(root, pid.to_s)
    FileUtils.mkdir_p(dir)
    File.write("#{dir}/stat", "#{pid} (test process) S #{parent} 1 1")
    File.binwrite("#{dir}/cmdline", arguments.join("\0") + "\0")
  end

  def test_healthcheck_matches_supervised_angie_and_portal_only
    Dir.mktmpdir do |root|
      process(root, 11, 1, '/usr/local/bin/ruby', '--disable=all', 'bin/start')
      process(root, 12, 11, 'ruby', '--disable=all', '/app/bin/portal')
      process(root, 13, 1, 'nginx: master process nginx')
      refute healthy_processes?(root)
      process(root, 13, 1, 'angie: worker process')
      refute healthy_processes?(root)
      process(root, 13, 1, '/usr/sbin/angie', '-t')
      refute healthy_processes?(root)
      process(root, 13, 999, 'angie: master process v1.11.0 #1 [/usr/sbin/angie]')
      refute healthy_processes?(root)
      process(root, 13, 1, 'angie: master process v1.11.0 #1 [/usr/sbin/angie]')
      assert healthy_processes?(root)
      process(root, 13, 1, '/usr/bin/qemu-aarch64-static', '/usr/sbin/angie-nodebug', '-g', 'daemon off;')
      assert healthy_processes?(root)
      process(root, 12, 1, 'ruby', '/app/bin/portal')
      refute healthy_processes?(root)
    end
  end

  def test_runtime_version_only_accepts_a_successful_angie_probe
    [['Angie version: Angie/1.12.2', true, '1.12.2'],
     ["Angie version: Angie/1.13.0 (build)\nnginx version: nginx/1.31.3\n", true, '1.13.0'],
     ['nginx version: nginx/1.31.3', true, nil],
     ['Angie version: Angie/1.13.0', false, nil]].each do |banner, success, expected|
      result = Object.new
      result.define_singleton_method(:success?) { success }
      Open3.stub(:capture2e, [banner, result]) do
        runtime = Class.new(RuntimePatch)
        if expected
          assert_equal expected, runtime.nginx_version
        else
          assert_nil runtime.nginx_version
        end
      end
    end
  end

  def test_container_launch_rejects_old_executable_and_unmanaged_candidates
    original = ENV['YSNP_CONTAINER']
    ENV['YSNP_CONTAINER'] = '1'
    ['/usr/sbin/nginx', '/tmp/angie', '/opt/ysnp/nginx.next/bin/nginx'].each do |path|
      assert_raises(RuntimeError) { NginxIsolation.command('/data', path) }
    end
    [true, false].each do |debug|
      target = debug ? '/usr/sbin/angie-debug' : '/usr/sbin/angie-nodebug'
      File.stub(:executable?, debug) do
        File.stub(:realpath, target) do
          assert_equal target, NginxIsolation.command('/data', '/usr/sbin/angie').last
        end
      end
    end
    File.stub(:realpath, '/tmp/angie-nodebug') do
      assert_raises(RuntimeError) { NginxIsolation.command('/data', '/usr/sbin/angie') }
    end
    assert_match NginxIsolation::PATCH, '/opt/ysnp/nginx-20261224-abc/bin/angie'
    refute_match NginxIsolation::PATCH, '/opt/ysnp/nginx-20261224-abc/bin/nginx'
    refute_match NginxIsolation::PATCH, '/opt/ysnp/nginx-20261224-abc/other/bin/angie'
  ensure
    ENV['YSNP_CONTAINER'] = original
  end
end
