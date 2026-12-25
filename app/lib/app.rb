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
require_relative 'request_block'
require_relative 'portal_protocol'
require_relative 'http_challenge'

class App
  include AuthRoutes
  include Admin
  include ApiRoutes

  ROOT = File.expand_path('..',__dir__)
  PUBLIC_ASSETS = %w[form.css form.js auth.js].freeze
  AUTH_FORMS = %r{\A/(?:login(?:/challenge)?|_gate/(?:setup|verify|change|account|logout|challenge))\z}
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

  # No session, API or form dispatch is reachable from this scope.
  def acme_response(env)
    @req = Rack::Request.new(env)
    path = @req.path_info
    token = path.delete_prefix(HttpChallenge::PREFIX)
    return denied unless (@req.get? || @req.head?) && @req.query_string.empty? &&
                         path.start_with?(HttpChallenge::PREFIX) && HttpChallenge::TOKEN.match?(token)
    if (content = HttpChallenge.lookup(env.fetch('HTTP_HOST'), token))
      headers = HEADERS.merge('content-type'=>'text/plain', 'content-length'=>content.bytesize.to_s)
      return [200, headers, @req.head? ? [] : [content]]
    end
    return [HttpChallenge::MISS, HEADERS.dup, []] if env['HTTP_X_GATE_PASSTHROUGH'] == '1'

    data = {'scope'=>'global', 'op'=>'global', 'peer'=>env['HTTP_X_GATE_IP'],
            'xff'=>env['HTTP_X_GATE_XFF'], 'real'=>env['HTTP_X_GATE_REAL'], 'cf'=>env['HTTP_X_GATE_CF']}.compact
    return denied unless PortalProtocol.valid?(data)
    decision = Access.check_global(*data.values_at('peer','xff','real','cf')) { |reason| return policy_denial(reason) }
    return denied unless decision == :allow
    [404, HEADERS.dup, []]
  end

  def handle(env)
    @scope = env.fetch('HTTP_X_GATE_SCOPE','')
    return acme_response(env) if @scope == 'acme'
    return denied unless (@scope == 'admin' && env['HTTP_X_GATE_CHECK'].to_s.empty?) || @scope == 'metrics'
    @req = Rack::Request.new(env)
    @path = @req.path_info
    @standalone = true
    if @scope == 'metrics'
      return [404, HEADERS.dup, []] unless @path == '/metrics' && Store.monitoring?
      return denied unless @req.scheme == 'http' && @req.get? && @req.query_string.empty?
      decision = Access.check(nil, env.fetch('HTTP_X_GATE_IP'), scope: 'admin', metrics: true) { |reason| return policy_denial(reason) }
      return denied unless decision == :allow
      return denied unless Monitoring.authorized?(env['HTTP_AUTHORIZATION'])
      monitor = Monitoring.current
      return [503, HEADERS.dup, []] unless monitor
      return [200, HEADERS.merge('content-type'=>Monitoring::TYPE), [monitor.prometheus]]
    end
    return [404, HEADERS.dup, []] if @scope == 'admin' && @path == '/metrics'
    @resource = Store.settings
    @peer = env.fetch('HTTP_X_GATE_IP')
    @ip = Access.client_ip(@peer,env['HTTP_X_FORWARDED_FOR'],env['HTTP_X_REAL_IP'], settings:@resource)
    decision = Access.check(nil, @ip, scope:'admin', peer:@peer, settings:@resource) { |reason| return policy_denial(reason) }
    return denied unless decision == :allow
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
      path = File.join(ROOT,'public',file)
      bytes = App.cached_file(path) { File.binread(path).freeze }
      return [200, HEADERS.merge('content-type'=>type), [bytes]]
    end

    if @scope == 'admin' && @path.start_with?('/api/')
      return limited_auth(json({error:'Retry later'},429)) { api_routes } if @req.post? && @path.match?(%r{/tokens(?:/2fa)?/?\z})
      return api_routes
    end
    return json({error:'Unsupported method'},405) unless @req.get? || @req.post?
    auth_form = AUTH_FORMS.match?(@path)
    if auth_form
      return denied if @req.post? && !@req.query_string.empty?
      @params = @req.post? ? AuthForm.parse(@req.body&.read(AuthForm::LIMIT + 1).to_s, @req.content_type) : {}
    else
      @params = @req.params
    end
    csrf_key = '__Host-csrf'
    @csrf = @req.cookies[csrf_key]
    create = !@csrf.to_s.match?(/\A[0-9a-f]{64}\z/)
    if @req.post?
      supplied = env['HTTP_X_CSRF_TOKEN'] || @params['_csrf']
      return denied if create || !Identity.same?(@csrf,supplied)
      return denied if env['HTTP_ORIGIN'] && env['HTTP_ORIGIN'] != @req.base_url
      if auth_form
        token = @params.delete('_csrf')
        return denied if token && !Identity.same?(@csrf, token)
        return denied unless AuthForm.valid?(@path.rpartition('/').last, @params, admin: true)
        @validated_envelope = AuthForm.envelope(@params['_sealed']) if @params.key?('_sealed')
      end
    end
    @csrf = SecureRandom.hex(32) if create
    response = dispatch
    Rack::Utils.set_cookie_header!(response[1],csrf_key,value:@csrf,secure:true,httponly:true,same_site: :strict,path:'/') if create
    response
  rescue Management::Forbidden, AuthForm::Invalid
    denied
  rescue ArgumentError, JSON::ParserError, Rack::BadRequest => e
    message = e.is_a?(JSON::ParserError) ? 'Invalid JSON document' : e.message
    @user && @user['admin'] ? error_page(message) : json({error:'Invalid request'},422)
  rescue Sequel::DatabaseError => e
    cause = e.wrapped_exception
    return denied if cause.is_a?(Management::Forbidden)
    if cause.is_a?(ArgumentError)
      return @user && @user['admin'] ? error_page(cause.message) : json({error:'Invalid request'},422)
    end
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
    false
  end

  def dispatch
    result = auth_routes
    return result if result
    return denied unless @scope == 'admin'
    return redirect(login_path) unless manager?(current_user)
    @user = current_user
    @standalone = false
    admin_routes
  end

  def h(value) = Rack::Utils.escape_html(value.to_s)
  def csrf_field = %(<input type="hidden" name="_csrf" value="#{h @csrf}">)
  def redirect(path) = [303,HEADERS.merge('location'=>path),[]]
  def json(data,status=200) = [status,HEADERS.merge('content-type'=>'application/json'),[JSON.generate(data)]]
  def denied = json({error:'Access denied'},403)

  def policy_denial(reason)
    return denied unless @req.get_header('HTTP_X_GATE_BLOCKS') == '1'
    headers = RequestBlock.headers(reason)
    return denied if headers.empty?
    [RequestBlock::INTERNAL, HEADERS.merge(headers), []]
  end

  # Only fixed templates and allowlisted static assets enter this cache. Never
  # retain a binding, a rendered response or request state. Recheck the file
  # on every use, including atomic replacements in a development checkout.
  FILE_LOCK = Mutex.new
  FILES = {}
  def self.cached_file(path)
    FILE_LOCK.synchronize do
      stat = File.stat(path)
      version = [stat.dev, stat.ino, stat.size, stat.mtime, stat.ctime]
      cached = FILES[path]
      return cached.last if cached && cached.first == version
      value = yield
      FILES[path] = [version, value]
      value
    end
  end

  def partial(name)
    path = File.join(ROOT, 'views', "#{name}.erb")
    template = App.cached_file(path) do
      mod = Module.new
      ERB.new(File.read(path, encoding: Encoding::UTF_8), trim_mode:'-').def_method(mod, 'render_view', path)
      mod.instance_method(:render_view)
    end
    template.bind_call(self)
  end

  def render(name,title)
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
