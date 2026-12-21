require_relative 'helper'
require_relative '../lib/app'
require 'rack/mock'

class ConsoleTest < GateTest
  IP = '192.0.2.1'

  def setup
    super
    Gate.setup
    @app = Rack::MockRequest.new(App.new)
    @owner = Store.save('users', 'username'=>'manager', 'enabled'=>true)
    @secret_list = Store.save('user_lists', 'name'=>'Accounting','enabled'=>true,'type'=>'local')
    @member = Store.save('members','username'=>'desk','enabled'=>true,'list_id'=>@secret_list['id'])
    @service = Store.save('streams','enabled'=>true,'user_list_ids'=>[@secret_list['id']],
                          'manager_ids'=>[@owner['id']],'login'=>'gui','name'=>'Private label')
    @scope = "streams:#{@service['id']}"
  end

  def request(verb,path,scope: 'admin',token:nil,ip: IP,params:{},csrf:true)
    cookie = "__Host-s_#{Identity.digest(scope)[0,12]}=#{token}; __Host-csrf=#{'a'*64}"
    params['_csrf']='a'*64 if csrf && verb=='POST'
    @app.request(verb,"https://portal.test#{path}",'HTTP_X_GATE_SCOPE'=>scope,
                 'HTTP_X_GATE_IP'=>ip,'HTTP_COOKIE'=>cookie,params:params)
  end

  def test_management_and_application_assets_are_private
    %w[admin].push(@scope).each do |scope|
      response = request('GET','/_gate/login',scope:scope)
      assert_equal 200, response.status
      refute_match(/tabler|nginx|puma|ruby|private label|192\.0\.2\.1|Accounting|Europe\/Vienna/i,response.body)
      %w[tabler.min.js tabler.min.css certificates.js gate.js].each do |asset|
        refute_equal 200, request('GET',"/_gate/#{asset}",scope:scope).status
      end
    end
    refute_equal Certificates.paths(nil).first, Certificates.fallback_paths.first
    assert_equal 403, request('POST','/_gate/challenge',csrf:false).status
  end

  def test_manager_can_remove_only_assigned_soft_locks
    token = Identity.issue('admin',Store.settings,@owner)
    %w[/settings /config /members/new /users /user_lists /lists /migration /streams/new].each do |path|
      assert_equal 403, request('GET',path,token:token).status, path
    end
    %w[soft hard white].product([@scope,'global','admin']).each do |type,scope|
      lock = Store.save('locks','scope'=>scope,'type'=>type,'rule'=>'192.0.2.25')
      url = "/locks/#{lock['id']}/delete"
      removable = type == 'soft' && scope == @scope
      assert_equal removable ? 303 : 403, request('POST',url,token:token).status
      assert_equal !removable, !!Store.get('locks',lock['id'])
    end
  end

  def test_grants_require_active_session_and_matching_ip
    token = Identity.issue(@scope,@service,@member)
    first,second = 2.times.map { SecureRandom.hex(32) }
    post = lambda do |id, action|
      request('POST','/_gate/stream',token:token,scope:@scope,params:{'token'=>id,'action'=>action})
    end
    refute Gate.stream_allowed?(@service['id'],IP)
    assert_equal 200, post.call(first, 'start').status
    assert Gate.stream_allowed?(@service['id'],IP)
    refute Gate.stream_allowed?(@service['id'],'192.0.2.2')
    assert_equal 200, post.call(second,'start').status
    assert_equal 200, post.call(first,'stop').status
    assert Gate.stream_allowed?(@service['id'],IP)
    assert_equal 422, post.call(first,'pulse').status
    Identity.revoke(@member['id'])
    refute Gate.stream_allowed?(@service['id'],IP)
  end

  def test_otp_exempt_session_cannot_move_to_other_ip
    list = Store.save('lists', 'type'=>'ip','name'=>'Office','entries'=>[IP])
    host = Store.save('hosts', @service.except('id').merge('login'=>'gui_totp','otp_bypass_ids'=>[list['id']]))
    scope = "hosts:#{host['id']}"
    token = Identity.issue(scope,host.merge('skip_otp'=>true),@member)
    header = "__Host-s_#{Identity.digest(scope)[0,12]}=#{token}"
    call = ->(ip, cookie) { @app.get('https://portal.test/_gate/check', 'HTTP_X_GATE_SCOPE'=>scope,
      'HTTP_X_GATE_CHECK'=>'1', 'HTTP_X_GATE_IP'=>ip, 'HTTP_COOKIE'=>cookie) }
    assert_equal 401, call.call(IP, '').status
    assert_equal 200, call.call(IP,header).status
    assert_equal 401, call.call('192.0.2.15',header).status
  end
end
