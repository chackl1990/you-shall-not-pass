# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/app'
require 'rack/mock'

class PortalTest < GateTest
  def test_fresh_process_and_private_channel
    worker = PortalProcess.new
    refute_equal Process.pid, worker.pid
    assert worker.alive?
    assert_match(/^Seccomp:\s+2$/, File.read("/proc/#{worker.pid}/status"))
    Dir["/proc/#{worker.pid}/task/*/status"].each do |file|
      assert_match(/^Seccomp:\s+2$/, File.read(file))
    end
    pages = 12.times.map do |index|
      Thread.new { worker.page('auth','login',index.even? ? 'o' : '') }
    end
    pages.each_with_index do |task, index|
      assert_equal index.even?, task.value.include?('id="code"')
      assert_equal index.odd?, task.value.include?('id="password"')
    end
    assert_includes worker.page('auth','verify','q'), '@@secret@@'
    assert_includes worker.page('auth','recovery',''), '@@codes@@'
    mixed = 16.times.map do |index|
      Thread.new { index.even? ? worker.healthy? : worker.page('auth','login','').include?('@@csrf@@') }
    end
    mixed.each { |task| assert task.value }
    assert_raises(IOError) { worker.page('auth','setup','') }
    refute worker.healthy?
    refute worker.alive?
    assert_raises(IOError) { worker.page('auth','login','') }
  ensure
    worker&.stop
  end

  def test_supervisor_replaces_lost_renderer_and_throttles_repeated_failures
    worker = PortalProcess.new
    initial = worker.pid
    assert_nil worker.recover(now: 0)
    worker.stop
    assert_raises(PortalProcess::Unavailable) { worker.page('auth','login','') }
    first = worker.recover(now: 1)
    assert first
    refute_equal initial, first
    assert worker.healthy?
    worker.stop
    assert_nil worker.recover(now: 2)
    assert_nil worker.stub(:launch, -> { raise IOError }) { worker.recover(now: 6) }
    refute worker.alive?
    assert_nil worker.recover(now: 15)
    assert worker.recover(now: 16)
    assert_includes worker.page('auth','login',''), 'id="password"'
  ensure
    worker&.stop
  end

  def test_one_failed_render_preserves_the_next_exchange
    hook = File.join(@tmp, 'broken_page.rb')
    File.write(hook, <<~RUBY)
      module FailedPage
        def html
          raise 'private error text' if @page == 'stream'
          super
        end
      end
      class Portal
        prepend FailedPage
      end
    RUBY
    spawn = Process.method(:spawn)
    inject = ->(env, ruby, *args) { spawn.call(env, ruby, "-r#{hook}", *args) }
    worker = Process.stub(:spawn, inject) { PortalProcess.new }
    error = assert_raises(PortalProcess::Unavailable) { worker.page('stream','-','c') }
    refute_includes error.message, 'private error text'
    assert worker.alive?
    assert_includes worker.page('auth','login',''), 'id="password"'
  ensure
    worker&.stop
  end

  def test_health_requires_real_render_and_private_scope
    worker = PortalProcess.new
    app = Rack::MockRequest.new(App.new(portal: worker))
    url = 'http://localhost/health'
    assert_equal 403, app.get(url).status
    env = {'HTTP_X_GATE_SCOPE'=>'health'}
    assert_equal 403, app.post(url, env).status
    assert_equal 403, app.get('http://localhost/_gate/login', env).status
    assert_equal 204, app.get(url, env).status
    broken = Object.new
    def broken.healthy? = false
    assert_equal 503, Rack::MockRequest.new(App.new(portal: broken)).get(url, env).status
  ensure
    worker&.stop
  end

  def test_management_and_credentials_stay_out_of_portal
    Gate.setup
    host = Store.save('hosts','enabled'=>true,'login'=>'gui','name'=>'Private internal name')
    worker = PortalProcess.new
    frames = []
    spy = Object.new
    spy.define_singleton_method(:page) { |*args| frames << args; worker.page(*args) }
    app = Rack::MockRequest.new(App.new(portal: spy))
    env = {'HTTP_X_GATE_SCOPE'=>'admin','HTTP_X_GATE_IP'=>'192.0.2.1','HTTP_COOKIE'=>"__Host-csrf=#{'a'*64}"}
    assert_equal 200, app.get('https://example.org/_gate/setup',env).status
    assert_empty frames
    env['HTTP_X_GATE_SCOPE'] = "hosts:#{host['id']}"
    page = app.get('https://example.org/_gate/login',env)
    assert_equal 200, page.status
    assert_includes page.body, 'a'*64
    refute_includes page.body, '@@'
    assert_equal [['auth','login','']], frames
  ensure
    worker&.stop
  end
end
