# frozen_string_literal: true

require 'rack'
require_relative 'identity'
require_relative 'access'

module AuthRoutes
  # Password checks use isolated queues. Failed attempts never sleep in a
  # worker. Management and portals also keep separate, bounded cooldowns.
  BASIC_SLOTS = SizedQueue.new(2)
  CHALLENGE_BURST = 12
  CHALLENGE_WINDOW = 5.0
  CHALLENGE_CLIENT_LIMIT = 4096

  class FormLimits
    attr_reader :sign_ins, :challenges

    def initialize
      @sign_ins = SizedQueue.new(2)
      @challenges = SizedQueue.new(1)
      @clients = {}
      @deadlines = {}
      @failures = {}
      @successful = {}
      @lock = Mutex.new
    end

    def cooldown(scope, ip, seconds = nil)
      key = [scope, ip]
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @lock.synchronize do
        if seconds
          @deadlines.delete(key)
          @deadlines[key] = now + seconds
          @deadlines.shift if @deadlines.size > CHALLENGE_CLIENT_LIMIT
          return seconds
        end
        deadline = @deadlines[key]
        return unless deadline
        return (deadline - now).ceil if deadline > now
        @deadlines.delete(key)
        nil
      end
    end

    # A completed login relaxes only the account throttle for that service.
    # Limit storage to five networks per account and one bounded LRU table.
    def remember_success(scope, ip, name)
      return unless name.is_a?(String) && name.bytesize.between?(1, 512)
      key = [scope, Identity.digest(name.downcase)]
      network = Access.rate_address(ip)
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @lock.synchronize do
        networks = @successful.delete(key) || {}
        networks.delete(network)
        networks[network] = now + 86_400
        networks.shift if networks.size > 5
        @successful[key] = networks
        @successful.shift if @successful.size > CHALLENGE_CLIENT_LIMIT
      end
    end

    # Fixed 60-second windows, bounded memory, no database writes or timers.
    # Account names (including nonexistent ones) are hashed and scoped. Only
    # failures count; nobody can create a permanent account or service lock.
    def failure_budget(scope, ip, name, stage, failed: false)
      network = Access.rate_address(ip)
      keys = [[[:network, scope, network, stage], 5], [[:service, scope, stage], 60]]
      account = [scope, Identity.digest(name.downcase)] if name.is_a?(String) && name.bytesize <= 512
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @lock.synchronize do
        if account
          expiry = @successful.dig(account, network)
          known = expiry && expiry > now && (stage == 'password' || stage == 'otp')
          keys << [[:account, *account, stage], 5] unless known
        end
        wait = nil
        keys.each do |key, limit|
          deadline, count = @failures.delete(key) || [now + 60, 0]
          deadline, count = now + 60, 0 if deadline <= now
          count += 1 if failed
          @failures[key] = [deadline, count] if count.positive?
          wait = [wait.to_i, (deadline - now).ceil].max if count >= limit
        end
        @failures.shift while @failures.size > CHALLENGE_CLIENT_LIMIT
        wait
      end
    end

    # Keep separate, bounded windows even when a console user shares an
    # address with portal clients. Only the counters need the mutex.
    def challenge_allowed?(ip)
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @lock.synchronize do
        window, count = @clients.delete(ip) || [now, 0]
        window, count = now, 0 if now - window >= CHALLENGE_WINDOW
        @clients[ip] = [window, count + 1]
        @clients.shift if @clients.size > CHALLENGE_CLIENT_LIMIT
        count < CHALLENGE_BURST
      end
    end
  end

  MANAGEMENT = FormLimits.new
  PORTAL = FormLimits.new

  def form_limits = @scope == 'admin' ? MANAGEMENT : PORTAL

  def with_auth_slot(slots, overload)
    begin
      slots.push(true, true)
    rescue ThreadError
      return overload
    end
    begin
      yield
    ensure
      slots.pop
    end
  end

  def limited_auth(overload, &block)
    with_auth_slot(form_limits.sign_ins, overload, &block)
  end

  def manager?(user) = Identity.manager?(user)

  def auth_cookie
    "__Host-s_#{Identity.digest(@scope)[0,12]}"
  end

  def auth_token = @req.cookies[auth_cookie]

  def ticket
    return @ticket if defined?(@ticket)
    @ticket = Identity.session(@scope, @resource, auth_token)
  end

  def current_user
    ticket[:user] if ticket && ticket[:step] == 'active'
  end

  def basic_host?
    @scope.start_with?('hosts:') && @resource['login'] == 'basic'
  end

  def local_password?(user)
    @scope == 'admin' || Identity.member_list(user)&.dig('type') == 'local'
  end

  def basic_sign_in(name = nil, password = nil)
    return false if login_wait || auth_budget(name, 'password')
    user = unless %i[hard soft].include?(Access.lock(@scope, @ip))
             Identity.password_user(@scope, @resource, name, password)
           end
    if user && user['force_change'] && local_password?(user)
      @force_change = true
      return false
    end
    accepted = Access.attempt(@scope, @ip, !!user)
    if accepted
      form_limits.remember_success(@scope, @ip, user['username'])
    else
      auth_budget(name, 'password', failed: true)
      login_delay
    end
    accepted
  end

  def form_binding(operation, form = nil)
    JSON.generate([@scope, @ip, @csrf, auth_token, operation, @resource['login'], form])
  end

  # Used also by non-login management forms. No plaintext fallback.
  def sealed_fields(stage = nil)
    raise ArgumentError, 'HTTPS is required.' unless @req.ssl?
    data = @validated_envelope || AuthForm.envelope(@params['_sealed'].to_s)
    fields = Identity.unseal(form_binding(@req.path_info, @params['_form']), data)
    AuthForm.validate_secrets!(stage, fields) if stage
    fields
  rescue AuthForm::Invalid
    raise ArgumentError, 'Secure form required. Reload and try again.'
  end

  def login_path = @scope == 'admin' ? '/login' : '/_gate/login'

  # Issue challenges only for the corresponding form and session step.
  def form_operation?(op)
    return op == '/login' if @path == '/login/challenge'
    case op
    when '/_gate/login' then @scope != 'admin' && !basic_host?
    when '/_gate/setup' then @scope == 'admin' && Store.all('users').empty?
    when '/_gate/verify' then ticket && %w[verify enroll].include?(ticket[:step])
    when '/_gate/change' then basic_host? || current_user || (ticket && ticket[:step] == 'change')
    when '/action-confirmation' then @scope == 'admin' && current_user
    when '/_gate/account' then @scope == 'admin' && current_user && current_user['totp_secret'].to_s.empty?
    when %r{\A/(?:backups|(?:users|members)(?:/[1-9]\d{0,18})?|certificates(?:/[1-9]\d{0,18}/(?:download|replace|revoke))?)\z}
      @scope == 'admin' && current_user && current_user['admin']
    else false
    end
  end

  def auth_routes
    challenge = @path == '/_gate/challenge' || (@scope == 'admin' && @path == '/login/challenge')
    if @req.post? && (challenge || @path == login_path || @path.match?(%r{\A/_gate/(?:setup|verify|change|account)\z}))
      signout = @path == '/_gate/account' && @params['action'] == 'signout'
      operation = challenge ? @params['operation'] : @path
      if !signout && AuthForm::CREDENTIAL_PATHS.include?(operation)
        return denied unless Identity.valid_form?(form_binding(operation), @params['_form'])
      end
      unless challenge || signout
        wait = login_wait
        return retry_login(wait) if wait
      end
      busy = json({error: 'Sign-in busy. Try again shortly.'}, 429)
      busy[1]['retry-after'] = '5'
      if challenge
        limits = form_limits
        return busy unless limits.challenge_allowed?(Access.rate_address(@ip))
        with_auth_slot(limits.challenges, busy) { limited_auth(busy) { dispatch_auth } }
      else
        limited_auth(busy) { dispatch_auth }
      end
    else
      dispatch_auth
    end
  end

  def dispatch_auth
    path = @req.path_info
    if @req.post? && (path == '/_gate/challenge' || (@scope == 'admin' && path == '/login/challenge'))
      return json({error: 'HTTPS required'}, 403) unless @req.ssl?
      op = @params['operation']
      return denied unless form_operation?(op)
      return json(Identity.challenge(form_binding(op, @params['_form'])))
    end
    if @scope == 'admin' && Store.all('users').empty?
      return redirect('/_gate/setup') unless path == '/_gate/setup'
      return setup_route
    end
    return unless path == login_path || path.match?(%r{\A/_gate/(?:setup|logout|verify|account|change)\z})
    return json({error: 'HTTPS required'}, 403) unless @req.ssl?
    return json({error: 'Method not allowed'}, 405) unless @req.get? || @req.post?
    return redirect('/') if @scope != 'admin' && !%w[basic gui gui_totp totp].include?(@resource['login'])
    case path
    when '/_gate/setup' then redirect(login_path)
    when login_path then login_route
    when '/_gate/logout'
      return json({error: 'POST required'}, 405) unless @req.post?
      Identity.destroy(auth_token, scope:@scope)
      response = redirect(login_path)
      Rack::Utils.delete_cookie_header!(response[1], auth_cookie, path: '/', secure: true)
      response
    when '/_gate/verify' then verify_route
    when '/_gate/change' then change_route
    when '/_gate/account' then account_route
    end
  end

  def auth_page(step, title, error = nil)
    @standalone = true
    @stage, @auth_error, @auth_title = step, error, title
    if %i[setup login verify change].include?(step) ||
       (step == :account && @scope == 'admin' && current_user['totp_secret'].to_s.empty?)
      operation = step == :login ? login_path : "/_gate/#{step}"
      @form_token = Identity.issue_form(form_binding(operation))
    end
    @retry_after = login_wait unless %i[recovery changed basic].include?(step)
    response = render('auth', title)
    response[1]['retry-after'] = @retry_after.to_s if @retry_after
    response[1]['cache-control'] = 'no-store'
    response
  end

  def login_wait = form_limits.cooldown(@scope, Access.rate_address(@ip))

  def auth_budget(name, stage, failed: false)
    form_limits.failure_budget(@scope, @ip, name, stage, failed: failed)
  end

  def login_delay
    code_only = @scope != 'admin' && @resource&.dig('login') == 'totp'
    seconds = code_only ? 5 : Store.settings.fetch('login_delay', 5).to_i.clamp(2, 60)
    form_limits.cooldown(@scope, Access.rate_address(@ip), seconds)
  end

  def retry_login(seconds)
    response = json({error: 'Please wait before trying again.'}, 429)
    response[1]['retry-after'] = seconds.to_s
    response
  end

  def invalid_login(step, setup: false, logged: false)
    Access.attempt(@scope, @ip, false, setup: setup) unless logged
    login_delay
    auth_page(step, 'Check your credentials', 'Access denied. Check your credentials.')
  end

  def issue_login(user, step: 'active', pending: nil, remember: false)
    remember &&= Identity.remember_allowed?(@scope)
    Identity.destroy(auth_token, scope:@scope) if auth_token
    token = Identity.issue(@scope, @resource, user, remember: remember, step: step, pending: pending)
    path = case step
           when 'active' then '/'
           when 'change' then '/_gate/change'
           else '/_gate/verify'
           end
    result = if path == '/' && @scope.start_with?('hosts:')
               render('continue', 'Signed in')
             else
               redirect(path)
             end
    options = { value: token, secure: true, httponly: true, same_site: :strict, path: '/' }
    options[:max_age] = Identity.remember_duration if remember && step == 'active'
    Rack::Utils.set_cookie_header!(result[1], auth_cookie, options)
    result
  end

  def setup_route
    return json({error: 'HTTPS required'}, 403) unless @req.ssl?
    return auth_page(:setup, 'Initial setup') unless @req.post?
    secrets = sealed_fields(:setup)
    return invalid_login(:setup, setup: true) unless Identity.setup_tokens.valid?(secrets['token'])
    name = @params['username'].to_s.strip
    zone = @params['timezone']
    unless name.match?(/\A[a-z0-9._@+-]{1,100}\z/i) && Admin::SERVER_ZONES.include?(zone)
      return auth_page(:setup, 'Check settings', 'Provide a valid username and IANA time zone.')
    end
    return auth_page(:setup, 'Check settings', 'Passwords must match.') unless secrets['password'] == secrets['confirm']
    password = Identity.password_hash(secrets['password'])
    logged = false
    user = Identity.setup_tokens.consume(secrets['token']) do
      logged = true
      next unless Access.attempt('admin', @ip, true, setup: true)
      @resource = Store.save('settings', Store.settings.merge('timezone'=>zone))
      Store.save('users', 'username'=>name, 'name'=>name, 'password_hash'=>password,
                          'admin'=>true, 'enabled'=>true, 'totp_required'=>@params['totp'] == '1')
    end
    return invalid_login(:setup, setup: true, logged: logged) unless user
    ENV['TZ'] = zone
    return issue_login(user, step: 'enroll', pending: Totp.random) if user['totp_required']
    issue_login(user, remember: @params['remember'] == '1')
  end

  def login_route
    return redirect('/') if ticket && ticket[:step] == 'active'
    return redirect('/_gate/verify') if @req.get? && ticket && %w[enroll verify].include?(ticket[:step])
    return redirect('/_gate/change') if @req.get? && ticket && ticket[:step] == 'change'
    return denied if basic_host? && @req.post?
    return auth_page(:basic, 'Basic authentication') if basic_host?
    return auth_page(:login, 'Sign in') unless @req.post?
    code_only = @resource['login'] == 'totp' && @scope != 'admin'
    return denied if @params.key?('username') == code_only
    return invalid_login(:login) if %i[hard soft].include?(Access.lock(@scope, @ip))
    stage = code_only ? 'otp' : 'password'
    name = @params['username']
    wait = auth_budget(name, stage)
    return retry_login(wait) if wait
    fields = sealed_fields(code_only ? :otp : :password)
    remember = !@scope.start_with?('streams:') && @params['remember'] == '1'
    if code_only
      valid = Array(@resource['totp_keys']).any? do |item|
        item.fetch('enabled', true) && Identity.accept_code(Store.decrypt(item.fetch('secret')), fields['code'])
      end
      unless valid
        auth_budget(nil, stage, failed: true)
        return invalid_login(:login)
      end
      return complete_login(nil, false)
    end
    user = Identity.password_user(@scope, @resource, @params['username'], fields['password'])
    unless user
      auth_budget(name, stage, failed: true)
      return invalid_login(:login)
    end

    if Identity.totp_required?(@scope, @resource, user)
      if user['totp_secret'].to_s.empty?
        return issue_login(user, step: 'enroll', pending: Totp.random, remember: remember)
      end
      return issue_login(user, step: 'verify', remember: remember)
    end
    complete_login(user, remember)
  end

  def complete_login(user, remember)
    if user && user['force_change'] && local_password?(user)
      return issue_login(user, step: 'change')
    end
    return invalid_login(:login, logged: true) unless Access.attempt(@scope, @ip, true)
    form_limits.remember_success(@scope, @ip, user['username']) if user
    issue_login(user, remember: remember)
  end

  def verify_route
    return redirect(login_path) unless ticket && %w[enroll verify].include?(ticket[:step])
    user = ticket.fetch(:user)
    enroll = ticket[:step] == 'enroll'
    secret = Store.decrypt(enroll ? ticket.fetch(:pending) : user.fetch('totp_secret'))
    if enroll
      uri = Totp.uri(secret, user.fetch('username'))
      @qr = EnrollmentQR.svg(uri)
      @secret = secret
    end
    return auth_page(:verify, enroll ? 'Set up your authenticator' : 'Two-step verification') unless @req.post?
    wait = auth_budget(user['username'], 'otp')
    return retry_login(wait) if wait
    code = sealed_fields(enroll ? :otp : :verify)['code']
    return invalid_login(:verify) if %i[soft hard].include?(Access.lock(@scope, @ip))
    valid = Identity.accept_code(secret, code) || (!enroll && Identity.accept_recovery(user, code))
    unless valid
      auth_budget(user['username'], 'otp', failed: true)
      return invalid_login(:verify)
    end
    return complete_login(user, ticket[:boot].nil?) unless enroll

    Store.db.transaction(mode: :immediate) do
      user = update_credential(user, 'totp_secret'=>Store.encrypt(secret))
      @recovery = Identity.generate_recovery(user)
    end
    login = complete_login(user, ticket[:boot].nil?)
    return login unless login[1]['set-cookie']
    @continue_path = login[1]['location'] || '/'
    response = auth_page(:recovery, 'Save your recovery codes')
    response[1]['set-cookie'] = login[1].fetch('set-cookie')
    response
  end

  def update_credential(user, changes)
    Store.db.transaction(mode: :immediate) do
      kind = @scope == 'admin' ? 'users' : 'members'
      fresh = Store.get(kind, user['id'])
      if changes.key?('password_hash') && !local_password?(fresh)
        raise ArgumentError, 'Account unavailable.'
      end
      raise ArgumentError, 'Account has changed. Sign in again.' unless fresh == user
      Identity.revoke(user['id'])
      Store.save(kind, user.merge(changes))
    end
  end

  def account_route
    return redirect(login_path) unless current_user
    return auth_page(:account, 'My account') if @req.get?
    return redirect(login_path) if basic_host?
    if @params['action'] == 'signout'
      Identity.revoke(current_user['id'])
      return redirect(login_path)
    end
    return redirect('/_gate/account') unless @scope == 'admin' && current_user['totp_secret'].to_s.empty?
    return invalid_login(:account) unless Identity.matches?(current_user['password_hash'], sealed_fields(:password)['password'])
    issue_login(current_user, step: 'enroll', pending: Totp.random)
  end

  def change_route
    forced = ticket && ticket[:step] == 'change'
    return redirect(login_path) unless basic_host? || forced || current_user
    return redirect('/_gate/account') if !basic_host? && !local_password?(ticket[:user])
    verify_code = @scope == 'admin' && !forced && !current_user['totp_secret'].to_s.empty?
    return auth_page(:change, 'Change password') if @req.get?
    return denied unless @params.key?('username') == basic_host?
    fields = sealed_fields(verify_code ? :change_with_code : :change)
    user = if basic_host?
             Identity.password_user(@scope, @resource, @params['username'], fields['password'])
           else
             ticket[:user]
           end
    allowed = user && local_password?(user) && Identity.matches?(user['password_hash'], fields['password'])
    allowed &&= user['force_change'] if basic_host?
    allowed &&= Identity.accept_code(Store.decrypt(user['totp_secret']), fields['code']) if verify_code
    return invalid_login(:change) unless allowed && !%i[hard soft].include?(Access.lock(@scope, @ip))
    unless fields['new_password'] == fields['confirm'] && !Identity.same?(fields['new_password'], fields['password'])
      return auth_page(:change, 'Change password', 'Choose a different password and check both entries match.')
    end
    password = Identity.password_hash(fields['new_password'])
    user = update_credential(user, 'password_hash'=>password, 'force_change'=>false)
    return auth_page(:changed, 'Password changed') if basic_host?
    complete_login(user, false)
  end
end
