# frozen_string_literal: true

require_relative 'helper'
require_relative '../lib/location_policy'
require_relative '../lib/access'

class LocationPolicyTest < GateTest
  def setup
    super
    @login = Store.save('user_lists', 'name'=>'Visitors', 'type'=>'local', 'enabled'=>true)['id']
    @local = Store.save('lists', 'name'=>'Local', 'type'=>'network', 'enabled'=>true, 'entries'=>['127.0.0.0/8'])['id']
    @policy = { 'login'=>'basic', 'user_list_ids'=>[@login], 'default_rule'=>'deny', 'allow_ids'=>[@local],
                'logic'=>'and', 'forward_auth'=>false }
    @host = { 'id'=>6, 'type'=>'proxy', 'login'=>'gui_totp', 'user_list_ids'=>[900], 'forward_auth'=>true,
              'cloudflare_only'=>true, 'bypass_ids'=>[@local], 'otp_bypass_ids'=>[@local],
              'locations'=>[{'path'=>'/public'}, {'path'=>'/private', 'access'=>@policy}] }
  end

  def resolve(index)
    LocationPolicy.resolve(@host, LocationPolicy.selector(@host, index))
  end

  def test_inheritance_and_replacement
    LocationPolicy.validate!(@host)
    assert_same @host, resolve(0)
    assert_same @host, resolve(1)
    resolved = resolve(2)
    assert_equal true, resolved.fetch('cloudflare_only')
    assert_equal 'basic', resolved.fetch('login')
    assert_equal [@login], resolved.fetch('user_list_ids')
    refute resolved.fetch('forward_auth')
    assert_empty resolved['bypass_ids']
    assert_empty resolved['otp_bypass_ids']
    assert_equal [@local], @host['bypass_ids']
    @host['cloudflare_only'] = false
    assert_equal :login, Access.check(resolve(2), '127.0.0.1', scope:'hosts:6')
    assert_equal :deny, Access.check(resolve(2), '192.0.2.1', scope:'hosts:6')
    @policy['logic'] = 'or'
    assert_equal :allow, Access.check(resolve(2), '127.0.0.1', scope:'hosts:6')
    assert_equal :login, Access.check(resolve(2), '192.0.2.1', scope:'hosts:6')
  end

  def test_unknown_stale_or_rebound_selector_is_denied
    assert_nil LocationPolicy.resolve(@host, nil)
    assert_nil LocationPolicy.resolve(@host, '02')
    assert_nil resolve(9)
    token = LocationPolicy.selector(@host, 2)
    @host['locations'].reverse!
    assert_nil LocationPolicy.resolve(@host, token)
    @host['locations'].last['path'] = '/'
    assert_nil resolve(0)
    @host['locations'].clear
    assert_nil LocationPolicy.resolve(@host, token)
    assert_same @host, LocationPolicy.resolve(@host, nil)
    @host['migration_blocked'] = true
    assert_nil LocationPolicy.resolve(@host, nil)
    assert_nil resolve(0)
  end

  def test_unavailable_network_and_user_lists_fail_closed
    @policy['allow_ids'] << 999
    assert_raises(ArgumentError) { LocationPolicy.validate!(@host) }
    assert_nil resolve(2)
    @policy['allow_ids'] = [Store.save('lists', 'type'=>'combined','enabled'=>true, 'list_ids'=>[@local, 999])['id']]
    assert_nil resolve(2)
    @policy['allow_ids'] = [@local]
    Store.delete('user_lists', @login)
    assert_nil resolve(2)
    assert_same @host, resolve(1)
  end

  def test_api_link_requires_current_policy
    row = Store.save('api_acls', 'name'=>'Migrated', 'has_items'=>true,
      'pass_auth'=>false,'satisfy_any'=>false, 'clients'=>[], 'networks'=>{}, 'list_id'=>@login)
    route = @host['locations'][1]
    route['access'] = LocationPolicy.api_policy(row)
    LocationPolicy.validate!(@host)
    refute resolve(2).fetch('forward_auth')
    row = Store.save('api_acls', row.merge('pass_auth'=>true))
    assert_nil resolve(2)
    route['access'] = LocationPolicy.api_policy(row)
    assert resolve(2).fetch('forward_auth')
    Store.delete('api_acls', row['id'])
    assert_nil resolve(2)
  end

  def test_invalid_or_unconverted_access_cannot_inherit
    route = @host['locations'][1]
    route['access'] = {'blocked'=>true}
    LocationPolicy.validate!(@host)
    assert_nil resolve(2)
    route.delete('access')
    route['npm_access_list_id'] = 999
    assert_nil resolve(2)
    [{}, {'login'=>'gui'}, {'login'=>'basic'}, {'login'=>'none','admin'=>true},
     {'login'=>'none', 'forward_auth'=>'false'}, {'login'=>'none','allow_ids'=>'1'}].each do |bad|
      route['access'] = bad
      assert_raises(ArgumentError) { LocationPolicy.validate!(@host) }
      assert_nil resolve(2)
    end
  end

  def test_reserved_and_duplicate_prefixes_are_rejected
    %w[/_gate/login /_nrg/check/1 /.well-known/acme-challenge/something /private].each do |prefix|
      @host['locations'].first['path'] = prefix
      assert_raises(ArgumentError) { LocationPolicy.validate!(@host) }
    end
  end
end
