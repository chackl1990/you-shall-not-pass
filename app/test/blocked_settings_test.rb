# frozen_string_literal: true

require_relative 'helper'
require_relative 'login_form_client'
require_relative '../lib/app'
require 'rack/mock'

class BlockedSettingsTest < GateTest
  include LoginFormClient
  def setup
    super
    Gate.setup
    @admin = Store.save('users', 'password_hash'=>action_hash, 'username'=>'operator', 'admin'=>true, 'enabled'=>true)
    token = Identity.issue('admin', Store.settings, @admin)
    @token = token
    @env = {'HTTP_X_GATE_SCOPE'=>'admin', 'HTTP_X_GATE_IP'=>'192.0.2.39',
            'HTTP_COOKIE'=>"__Host-s_#{Identity.digest('admin')[0,12]}=#{token}; __Host-csrf=#{'a'*64}"}
    @app = Rack::MockRequest.new(App.new)
  end

  def settings(changes = nil)
    url = 'https://console.test/settings'
    return @app.get(url, @env) unless changes
    @app.post(url, @env.merge(params: changes.merge('_csrf'=>'a'*64, '_confirmation'=>action_proof(@token, '/settings', ip:'192.0.2.39'))))
  end

  def test_settings_follow_security_by_default_and_preserve_explicit_choices
    assert_equal '444', Store.settings['blocked_response']
    assert_equal Management::DEFAULT_SITES.sort, Admin::UNMATCHED_RESPONSES.keys.sort
    # Existing installations may be missing both keys.
    Store.save('settings', Store.settings.except('blocked_response', 'default_site'))
    page = settings
    assert_equal 200, page.status
    assert_includes page.body, 'Blocked connection handling'
    assert_includes page.body, '<option value="444" selected>Close connection without response (444)'
    assert_includes page.body, '<option value="block" selected>Follow Security'
    assert_includes page.body, 'Cloudflare may show error 520'
    applies = 0
    Proxy.stub(:apply, -> { applies += 1 }) do
      assert_equal 303, settings('blocked_response'=>'403', 'default_site'=>'block').status
      assert_equal '403', Store.settings['blocked_response']
      assert_includes settings.body, '<option value="403" selected>Return Forbidden (403)'
      assert_equal 303, settings('default_site'=>'404').status
      assert_equal 303, settings('blocked_response'=>'444').status
      assert_equal '444', Store.settings['blocked_response']
      assert_equal '404', Store.settings['default_site']
      assert_equal 3, applies
    end
  end

  def test_invalid_or_unprivileged_changes_never_reach_nginx
    manager = Store.save('users', 'username'=>'manager', 'enabled'=>true)
    before = Store.settings
    Proxy.stub(:apply, -> { flunk 'Invalid response reached NGINX' }) do
      assert_raises(Management::Forbidden) { Management.save('settings', {'id'=>1, 'blocked_response'=>'403'}, manager) }
      ['', '404', '444;', '0', ['403']].each do |bad|
        assert_equal 422, settings('blocked_response'=>bad).status
      end
      assert_equal 422, settings('default_site'=>'500').status
      assert_equal before, Store.settings
    end
  end
end
