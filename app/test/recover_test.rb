# frozen_string_literal: true

require 'open3'
require_relative 'helper'

class RecoverTest < GateTest
  def cli(*args)
    Open3.capture2e({ 'DATA' => @tmp }, RbConfig.ruby, File.expand_path('../bin/recover', __dir__), *args)
  end

  def test_status_and_targeted_recovery
    Store.save('users', 'username' => 'admin', 'admin' => true, 'enabled' => true, 'password_hash' => 'private')
    list = Store.save('lists', 'name' => 'Deny')
    id = list['id'].to_s
    Store.save('settings', Store.settings.merge('global_ids' => [list['id']], 'management_domain' => 'admin.test',
                                                'management_certificate_id' => 123))
    lock_id = Store.save('locks', 'type' => 'soft', 'scope' => 'admin', 'rule' => '192.0.2.1')['id'].to_s
    white_id = Store.save('locks', 'type' => 'white', 'scope' => 'global', 'rule' => '192.0.2.2')['id'].to_s
    text, status = cli('status')
    assert status.success?, text
    assert_equal ['admin'], JSON.parse(text)['administrators']
    refute_includes text, 'private'
    refute cli('unlock', white_id, '--confirm').last.success?
    refute cli('unlock', lock_id).last.success?
    assert Store.get('locks', lock_id)
    assert cli('unlock', lock_id, '--confirm').last.success?
    assert_nil Store.get('locks', lock_id)
    assert cli('unblock', id, '--confirm').last.success?
    assert_empty Store.settings['global_ids']
    assert Store.get('lists', id)
    assert cli('reset-management', '--confirm').last.success?
    assert_nil Store.settings['management_domain']
    assert_nil Store.settings['management_certificate_id']
    assert_equal 3, Store.all('audit').length
    refute cli('reset-password', 'admin', '--confirm').last.success?
  end
end
