# frozen_string_literal: true

require_relative 'auth_routes'
require_relative 'gate'
require_relative 'portal_protocol'
require_relative 'request_block'

# Management owns policy and credentials. This object cannot dispatch to
# Rack, the console, the API, setup, metrics or the template engine.
class PortalPolicy
  include AuthRoutes

  # Narrow adapter for the existing sign-in state machine. Only enumerated
  # operations have a form binding, independent of the original request URI.
  Action = Struct.new(:path_info, :submit) do
    def post? = submit
    def get? = !submit
    def ssl? = true
  end

  attr_reader :verified_visitor

  def call(data, access: false)
    @verified_visitor = nil
    @access = access
    @scope = data['scope'] if data.is_a?(Hash)
    return denied(:invalid_metadata) unless PortalProtocol.valid?(data)
    # The inherited form channels cannot issue NGINX access checks or vice versa.
    return denied(:wrong_channel) unless access == %w[check global redirect].include?(data['op'])
    op = data.fetch('op')
    peer = data.fetch('peer')
    if op == 'global' || op == 'redirect'
      decision = Access.check_global(peer, data['xff'], data['real'], data['cf']) { |reason| return denied(reason) }
      return denied unless decision == :allow
      return [204, {}, nil] if op == 'global'
    end
    kind, id = @scope.split(':')
    @resource, settings = Store.service_policy(kind, id)
    return denied(:host_inactive) unless @resource && @resource['enabled']
    if op == 'check' || (op == 'redirect' && data['selector'])
      return denied(:import_pending) if @resource['migration_blocked']
      @resource = LocationPolicy.resolve(@resource, data['selector']) { |reason| return denied(reason) }
      return denied(:invalid_location) unless @resource
    elsif op != 'redirect'
      return denied unless Proxy.login?(@resource)
    end
    @ip = if @resource['cloudflare_only']
            Access.client_ip(peer, nil, data['cf'], cloudflare:true) { |ip| @verified_visitor = ip }
          else
            Access.client_ip(peer, data['xff'], data['real'], settings: settings)
          end
    decision = Access.check(@resource, @ip, scope:@scope, peer:peer, settings:settings) { |reason| return denied(reason) }
    return denied unless %i[allow login].include?(decision)
    # Redirects are fixed by NGINX and never authorize a backend or a login.
    return [204, {}, nil] if op == 'redirect'
    return [200, {}, nil] if op == 'asset'
    return approved if op == 'check' && decision == :allow
    @token = data['session']
    # A missing session cannot pass a GUI check. Only look up OTP
    # exemptions when evaluating a session fingerprint or a portal action.
    if kind == 'streams'
      @resource = Gate.stream_context(@resource, @ip, decision)
    elsif op != 'check' || (@token && data['tls'] == '1' && !basic_host?)
      @resource['skip_otp'] = Access.skip_otp?(@resource, @ip)
    end
    return check(data) if op == 'check'
    return authorized? ? [200, {}, nil] : denied if op == 'stream_asset'
    @req = Action.new("/_gate/#{op}", data['submit'] == '1')
    @path = @req.path_info
    @csrf = data.fetch('csrf')
    @params = data.slice(*PortalProtocol::ACTIONS.fetch(op))
    op == 'stream' ? stream_page : (auth_routes || denied)
  rescue ArgumentError, KeyError, TypeError, JSON::ParserError
    json({error: 'Invalid request'}, 422)
  rescue StandardError => e
    Logbook.event('ruby_management', "Portal decision failed (#{e.class})")
    [503, {}, nil]
  end

  private

  def auth_token = @token
  def authorized? = ticket && ticket[:step] == 'active'
  def denied(reason = nil)
    Logbook.access_denied(@scope, reason) if @access && reason
    [403, RequestBlock.headers(reason), nil]
  end
  def redirect(path) = [303, {'location'=>path}, nil]
  def json(data, status=200) = [status, {}, {'data'=>data}]

  def approved
    # Only the fixed console upstream needs the already verified client IP.
    [200, @resource['type'] == 'management' ? {'x-gate-client'=>@ip} : {}, nil]
  end

  def check(data)
    if basic_host?
      if data['tls'] == '1' && data['basic']
        credentials = Base64.strict_decode64(data['basic']).force_encoding('UTF-8')
        name, separator, password = credentials.partition(':')
        if !separator.empty? && credentials.valid_encoding? && with_auth_slot(BASIC_SLOTS, false) { basic_sign_in(name, password) }
          return approved
        end
        return [403, {'x-gate-redirect'=>'change'}, nil] if @force_change
      end
      return [401, {'www-authenticate'=>'Basic realm="Restricted", charset="UTF-8"'}, nil]
    end
    data['tls'] == '1' && authorized? ? approved : [401, {}, nil]
  rescue ArgumentError
    denied(:invalid_credentials)
  end

  def stream_page
    if @resource['network_grant_ip'] && !authorized?
      return render('confirm_stream', 'Access') if @req.get?
      return denied unless @params['action'] == 'confirm'
      return issue_login(nil)
    end
    return redirect(login_path) unless authorized?
    if @req.post?
      return json(Gate.touch(@resource, @ip, @params['token'], @params['action'], session:ticket.fetch(:verifier)))
    end
    render('stream', 'Stream access')
  end

  # Return only values used by this specific screen. In particular no names,
  # stream details, provisioning secrets or hashes on anonymous login pages.
  def render(name, _title)
    stage = name == 'auth' ? @stage.to_s : '-'
    account = current_user if stage == 'account'
    flags = {
      s: stage == 'login' && @scope.start_with?('streams:'), b: stage == 'change' && basic_host?,
      l: account && local_password?(account),
      t: account && !account['totp_secret'].to_s.empty?, o: stage == 'login' && @resource['login'] == 'totp',
      d: @retry_after, e: @auth_error, c: name == 'stream' && @resource['tcp'], u: name == 'stream' && @resource['udp'],
      r: name == 'stream' && Gate.connection_mode(@resource) == 'restricted',
      q: stage == 'verify' && @qr
    }.select { |_, enabled| enabled }.keys.join
    values = {'title'=>@auth_title, 'error'=>@auth_error, 'username'=>account&.fetch('username')}.compact
    values['form'] = @form_token if @form_token
    values['delay'] = @retry_after.to_s if @retry_after
    values.merge!('secret'=>@secret, 'qr'=>@qr) if stage == 'verify' && @qr
    values.merge!('continue'=>@continue_path, 'codes'=>@recovery) if stage == 'recovery'
    if name == 'stream'
      values.merge!('ip'=>@ip, 'name'=>@resource['name'], 'port'=>@resource['incoming_port'],
                    'timeout'=>@resource.fetch('timeout',30))
    end
    [200, {}, {'page'=>name, 'stage'=>stage, 'flags'=>flags, 'values'=>values}]
  end
end
