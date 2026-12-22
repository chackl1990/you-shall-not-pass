# frozen_string_literal: true

require 'rack'
require 'erb'
require 'time'
require_relative 'gate'
require_relative 'auth_routes'
require_relative 'migration'
require_relative 'admin'
require_relative 'api'
require_relative 'monitoring'
require_relative 'portal_process'

class App
  include PortalResponse
  include AuthRoutes
  include Admin
  include ApiRoutes

  ROOT = File.expand_path('..',__dir__)
  PUBLIC_ASSETS = %w[form.css form.js auth.js].freeze
  ASSETS = %w[monitoring.css monitoring.js mark.svg icon.svg tabler.min.css tabler.min.js gate.css gate.js certificates.js access.js locations.js locations.css].freeze
  HEADERS = {
    'cache-control'=>'no-store', 'referrer-policy'=>'same-origin',
    'x-content-type-options'=>'nosniff', 'x-frame-options'=>'DENY',
    'content-security-policy'=>"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'"
  }.freeze

  def initialize(portal: nil)
    @portal = portal
  end

  def call(env)
    if env['HTTP_X_GATE_SCOPE'] == 'health'
      return denied unless env['PATH_INFO'] == '/health' && env['REQUEST_METHOD'] == 'GET' && @portal
      return [@portal.healthy? ? 204 : 503, HEADERS.dup, []]
    end
    # curl -I should follow the same access checks and redirects as GET /.
    head = env['HTTP_X_GATE_SCOPE'] == 'admin' && env['REQUEST_METHOD'] == 'HEAD' && env['PATH_INFO'] == '/'
    result = self.class.new(portal: @portal).handle(head ? env.merge('REQUEST_METHOD'=>'GET') : env)
    return [result[0], result[1], []] if head
    if env['HTTP_X_GATE_SCOPE'] == 'admin' && %w[/_gate/challenge /login/challenge].include?(env['PATH_INFO']) && result[0] >= 400
      self.class.warn_challenge(result[0])
    end
    result
  rescue SyntaxError => e
    Logbook.event('ruby_management', 'Template compilation failed')
    warn "Template compilation failed: #{e.backtrace.first}"
    json({error:'Request failed'},500)
  end

  def self.warn_challenge(status)
    now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    return if @challenge_warning && now - @challenge_warning < 60
    @challenge_warning = now
    Logbook.management "Ruby: management form challenge failed (HTTP #{status}). Check the browser origin and cookies."
  end

  def handle(env)
    @req = Rack::Request.new(env)
    @path = @req.path_info
    @scope = env.fetch('HTTP_X_GATE_SCOPE','')
    @standalone = true
    if @scope == 'metrics'
      return [404, HEADERS.dup, []] unless @path == '/metrics' && Store.monitoring?
      return denied unless @req.scheme == 'http' && @req.get? && @req.query_string.empty?
      return denied if Access.check(nil, env.fetch('HTTP_X_GATE_IP'), scope: 'admin', metrics: true) == :deny
      return denied unless Monitoring.authorized?(env['HTTP_AUTHORIZATION'])
      monitor = Monitoring.current
      return [503, HEADERS.dup, []] unless monitor
      return [200, HEADERS.merge('content-type'=>Monitoring::TYPE), [monitor.prometheus]]
    end
    return [404, HEADERS.dup, []] if @scope == 'admin' && @path == '/metrics'
    if @scope == 'admin'
      @resource = Store.settings
    elsif /\A(hosts|streams):(\d+)\z/ =~ @scope
      @resource = Store.get($1,$2)
      return denied unless @resource && @resource['enabled']
    else
      return denied
    end
    if @scope.start_with?('hosts:') && env['HTTP_X_GATE_CHECK'] == '1' && @path == '/_gate/check'
      @resource = LocationPolicy.resolve(@resource, env['HTTP_X_GATE_LOCATION'])
      return denied unless @resource
    end
    peer = env.fetch('HTTP_X_GATE_IP')
    @peer = peer if @scope == 'admin'
    @ip = if @resource['cloudflare_only']
            Access.client_ip(peer,nil,env['HTTP_CF_CONNECTING_IP'],cloudflare:true)
          else
            Access.client_ip(peer,env['HTTP_X_FORWARDED_FOR'],env['HTTP_X_REAL_IP'])
          end
    @decision = Access.check(@scope == 'admin' ? nil : @resource,@ip,scope:@scope,peer:peer)
    return denied if @decision == :deny
    if @scope.start_with?('streams:')
      @resource = Gate.stream_context(@resource, @ip, @decision)
    elsif @scope != 'admin'
      @resource['skip_otp'] = Access.skip_otp?(@resource,@ip)
    end
    return [204,{},[]] if @scope == 'admin' && env['HTTP_X_GATE_CHECK'] == '1' && @path == '/_gate/check'
    return check if env['HTTP_X_GATE_CHECK'] == '1' && @path == '/_gate/check' && @scope.start_with?('hosts:')
    return denied unless @req.ssl?
    if @scope == 'admin' && @path == '/monitoring/live'
      return [404, HEADERS.dup, []] unless Store.monitoring?
      monitor = Monitoring.current
      return [503, HEADERS.dup, []] unless monitor
      return denied unless @req.get? && manager?(current_user)
      return json(monitor.dashboard(current_user))
    end
    login_asset = @scope == 'admin' && @path.start_with?('/login/')
    file = @path.delete_prefix(login_asset ? '/login/' : '/_gate/')
    if login_asset ? PUBLIC_ASSETS.include?(file) : @path.start_with?('/_gate/') && asset_allowed?(file)
      type = Rack::Mime.mime_type(File.extname(file))
      return [200, HEADERS.merge('content-type'=>type), [File.binread(File.join(ROOT,'public',file))]]
    end

    if @scope == 'admin' && @path.start_with?('/api/')
      return limited_auth(json({error:'Retry later'},429)) { api_routes } if @req.post? && @path.match?(%r{/tokens(?:/2fa)?/?\z})
      return api_routes
    end
    return json({error:'Unsupported method'},405) unless @req.get? || @req.post?
    @params = @req.params
    csrf_key = '__Host-csrf'
    @csrf = @req.cookies[csrf_key]
    create = !@csrf.to_s.match?(/\A[0-9a-f]{64}\z/)
    if @req.post?
      supplied = env['HTTP_X_CSRF_TOKEN'] || @params['_csrf']
      return denied if create || !Identity.same?(@csrf,supplied)
      return denied if env['HTTP_ORIGIN'] && env['HTTP_ORIGIN'] != @req.base_url
    end
    @csrf = SecureRandom.hex(32) if create
    response = dispatch
    Rack::Utils.set_cookie_header!(response[1],csrf_key,value:@csrf,secure:true,httponly:true,same_site: :strict,path:'/') if create
    response
  rescue PortalProcess::Unavailable
    Logbook.event('ruby_public', 'Login page unavailable')
    json({error:'Request failed'},503)
  rescue Management::Forbidden
    denied
  rescue ArgumentError, JSON::ParserError, Rack::BadRequest => e
    message = e.is_a?(JSON::ParserError) ? 'Invalid JSON document' : e.message
    @user && @user['admin'] ? error_page(message) : json({error:'Invalid request'},422)
  rescue Sequel::DatabaseError => e
    cause = e.wrapped_exception
    return denied if cause.is_a?(Management::Forbidden)
    return error_page(cause.message) if @user && @user['admin'] && cause.is_a?(ArgumentError)
    Logbook.management "Request failed: #{cause.class}"
    json({error:'Request failed'},500)
  rescue StandardError => e
    Logbook.event('ruby_management', "Request failed: #{e.class}")
    warn "Request failed: #{e.class} at #{e.backtrace.first(3).join(' ')}"
    json({error:'Request failed'},500)
  end

  def asset_allowed?(file)
    return true if PUBLIC_ASSETS.include?(file)
    return manager?(current_user) if @scope == 'admin' && ASSETS.include?(file)
    file == 'stream.js' && @scope.start_with?('streams:') && authorized?
  end

  def dispatch
    result = auth_routes
    return result if result
    return stream_page if @scope.start_with?('streams:') && @path == '/_gate/stream'
    return denied unless @scope == 'admin'
    return redirect(login_path) unless manager?(current_user)
    @user = current_user
    @standalone = false
    admin_routes
  end

  def check
    if @decision == :login && !authorized?
      return [403,{'x-gate-redirect'=>'change'},[]] if @force_change
      return [401,{'www-authenticate'=>'Basic realm="Restricted", charset="UTF-8"'},[]] if basic_host?
      return [401,{},[]]
    end
    cookies = @req.get_header('HTTP_COOKIE').to_s.split(/[;,]/).map(&:strip)
    cookies.reject! { |part| part.match?(/\A(?:__Host-(?:csrf=|s_[a-f0-9]{12}=|nrg_)|nrg_)/i) }
    [200,{'x-gate-cookie'=>cookies.join('; ')},[]]
  end

  def stream_page
    if @resource['network_grant_ip'] && !authorized?
      return render('confirm_stream','Access') if @req.get?
      return denied unless @params['action'] == 'confirm'
      return issue_login(nil)
    end
    return redirect(login_path) unless authorized?
    if @req.post?
      Gate.touch(@resource,@ip,@params['token'],@params['action'],session:ticket.fetch(:verifier))
      return json({active:@params['action']!='stop'})
    end
    render('stream','Stream access')
  end

  def h(value) = Rack::Utils.escape_html(value.to_s)
  def csrf_field = %(<input type="hidden" name="_csrf" value="#{h @csrf}">)
  def redirect(path) = [303,HEADERS.merge('location'=>path),[]]
  def json(data,status=200) = [status,HEADERS.merge('content-type'=>'application/json'),[JSON.generate(data)]]
  def denied = json({error:'Access denied'},403)

  def partial(name)
    ERB.new(File.read(File.join(ROOT,'views',"#{name}.erb"), encoding: Encoding::UTF_8),trim_mode:'-').result(binding)
  end

  def render(name,title)
    if @scope && @scope != 'admin'
      return [200, HEADERS.merge('content-type'=>'text/html; charset=utf-8'),[portal_html(name)]]
    end
    @title = title
    @content = partial(name)
    if %w[editor lists certificates certificate_detail].include?(name) && @kind != 'settings'
      @editor = @content
      @editor_title = @title
      @return_url = @parent ? "/user_lists/#{@parent['id']}" : "/#{@kind}"
      @title = NAMES.fetch(@kind)
      @items = visible(@kind) unless @parent
      @content = @parent ? '' : partial('index')
    end
    [200, HEADERS.merge('content-type'=>'text/html; charset=utf-8'),[partial('layout')]]
  end

  def error_page(message)
    @message = message
    page = render('error','Could not save your request')
    page[0] = 422
    page
  end
end
