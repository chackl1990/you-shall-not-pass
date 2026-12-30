# frozen_string_literal: true

require 'fileutils'
require 'digest'
require 'ipaddr'
require 'io/wait'
require 'open3'
require 'securerandom'
require 'socket'
require 'time'
require_relative 'store'
require_relative 'logbook'
require_relative 'location_policy'
require_relative 'angie_isolation'
require_relative 'request_block'
require_relative 'native_access'
require_relative 'http_challenge'

# Only administrator-authored advanced sections are allowed to contain raw
# Angie directives. Everything else is rendered from validated scalar values.
module Proxy
  extend self
  ConfigError = Class.new(ArgumentError)
  MUTEX = Mutex.new
  LABEL = /[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?/i
  SAFE_PATH = %r{\A/[a-zA-Z0-9._~+%/@=-]*\z}
  REDIRECT_CODES = [300, 301, 302, 303, 307, 308].freeze
  UPSTREAM_VERSIONS = {'1.1'=>'HTTP/1.1 (default)', '2'=>'HTTP/2', '3'=>'HTTP/3 (QUIC)'}.freeze

  TUNING = {
    'proxy_connect_timeout'=>'10s', 'proxy_read_timeout'=>'3600s',
    'proxy_send_timeout'=>'120s', 'send_timeout'=>'120s',
    'client_body_buffer_size'=>'128k', 'client_max_body_size'=>'100m'
  }.freeze

  WORKER_MODES = {'low_memory'=>'Low Memory (1 worker)', 'balanced'=>'Balanced (2 workers)', 'custom'=>'Custom'}.freeze
  KEEPALIVE_MAX_POOLS = 64
  KEEPALIVE_CONNECTIONS = 2

  def performance_settings!(settings)
    mode = settings.fetch('worker_mode', 'balanced')
    raise ConfigError, 'Choose an Angie worker mode' unless WORKER_MODES.key?(mode)
    workers = settings.fetch('worker_count', 2)
    raise ConfigError, 'Choose 1–8 Angie workers' unless workers.is_a?(Integer) && (1..8).cover?(workers)
    %w[quic_gso tls_session_cache native_metrics].each do |key|
      raise ConfigError, "Invalid #{key}" if settings.key?(key) && ![true, false].include?(settings[key])
    end
    settings
  end

  def workers(settings)
    performance_settings!(settings)
    case settings.fetch('worker_mode', 'balanced')
    when 'low_memory' then 1
    when 'custom' then settings.fetch('worker_count', 2)
    else 2
    end
  end

  def new_host(websockets: true)
    {'force_ssl'=>true, 'upstream_verify'=>true, 'upstream_http_version'=>'1.1', 'http2'=>true, 'http3'=>true, 'websockets'=>websockets, 'block_exploits'=>true,
     'proxy_redirect'=>false, 'proxy_buffering'=>false, 'proxy_request_buffering'=>false, 'upstream_keepalive'=>false,
     'tuning'=>TUNING.merge('proxy_read_timeout'=>websockets ? '3600s' : '120s').transform_values { |value| {'enabled'=>true, 'value'=>value} }}
  end

  ERROR_PAGE_FIELDS = %w[error_page_mode error_html].freeze
  ERROR_PAGE_MODES = {'neutral'=>'Neutral page', 'html'=>'Custom HTML'}.freeze
  HOST_ERROR_PAGE_MODES = {'inherit'=>'Use global settings'}.merge(ERROR_PAGE_MODES).freeze

  def validate_error_page!(row, global: false)
    modes = global ? ERROR_PAGE_MODES : HOST_ERROR_PAGE_MODES
    mode = row.fetch('error_page_mode', global ? 'neutral' : 'inherit')
    html = row.fetch('error_html', '')
    raise ConfigError, 'Choose an error page mode' unless modes.key?(mode)
    raise ConfigError, 'Custom HTML must be text of at most 256 KiB' unless html.is_a?(String) && html.bytesize <= 262_144
    raise ConfigError, 'Enter custom HTML' if mode == 'html' && html.strip.empty?
  end

  def error_html(row, global: nil)
    validate_error_page!(row, global: global.nil?)
    mode = row.fetch('error_page_mode', global ? 'inherit' : 'neutral')
    return error_html(global) if mode == 'inherit'
    row['error_html'] if mode == 'html'
  end

  def error_filename(html)
    "error-#{Digest::SHA256.hexdigest(html)}.html"
  end

  AVAILABILITY_ACTIONS = {'neutral'=>'Neutral page', 'target'=>'Alternative destination', 'html'=>'Custom HTML'}.freeze
  AVAILABILITY_FIELDS = (%w[maintenance_enabled] + %w[offline maintenance].flat_map do |mode|
    %w[action scheme target port html].map { |field| "#{mode}_#{field}" }
  end).freeze

  def availability_action(item, mode)
    item.fetch("#{mode}_action", 'neutral')
  end

  def availability_html(item, mode)
    item.fetch("#{mode}_html", '')
  end

  def availability_destination(item, mode)
    scheme = item.fetch("#{mode}_scheme", 'http')
    raise ConfigError, 'Choose HTTP or HTTPS for the alternative destination' unless %w[http https].include?(scheme)
    name = host(item["#{mode}_target"])
    "#{scheme}://#{endpoint(name)}:#{port(item["#{mode}_port"])}"
  end

  def validate_availability!(item)
    if item.key?('maintenance_enabled') && ![true, false].include?(item['maintenance_enabled'])
      raise ConfigError, 'Invalid maintenance mode'
    end
    %w[offline maintenance].each do |mode|
      action = availability_action(item, mode)
      raise ConfigError, 'Choose an availability response' unless AVAILABILITY_ACTIONS.key?(action)
      html = availability_html(item, mode)
      raise ConfigError, 'Custom HTML must be text of at most 256 KiB' unless html.is_a?(String) && html.bytesize <= 262_144
      raise ConfigError, 'Enter custom HTML' if action == 'html' && html.empty?
      if action == 'target'
        availability_destination(item, mode)
        alternative = [host(item["#{mode}_target"]), port(item["#{mode}_port"])]
        [item, *Array(item['locations'])].each do |route|
          next if route['target'].to_s.empty? || route['port'].nil?
          primary = [host(route['target'].partition('/').first), port(route['port'])]
          raise ConfigError, 'Choose an alternative destination different from the primary destination and custom locations.' if alternative == primary
        end
      end
    end
    if item['maintenance_enabled'] && [item['advanced'], *Array(item['locations']).map { |r| r['advanced'] }].any? { |raw| !RuntimeDirectory.without_comments(raw.to_s).strip.empty? }
      raise ConfigError, 'Remove custom server and location directives before enabling maintenance mode.'
    end
  end

  def availability_page(item, mode)
    "availability-#{Digest::SHA256.hexdigest(availability_html(item, mode))}.html"
  end

  # Internal pages are only reached after the public location's auth_request.
  # No user-supplied HTML is interpolated into Angie directives.
  def availability_config(item, quic:)
    mode = item['maintenance_enabled'] ? 'maintenance' : 'offline'
    action = availability_action(item, mode)
    return '' if mode == 'offline' && action == 'neutral'
    uri = "/_nrg/availability-#{mode}"
    html = action != 'neutral' && !availability_html(item, mode).empty?
    message = mode == 'maintenance' ? 'Service temporarily unavailable due to maintenance.' : 'Service temporarily unavailable.'
    headers = <<~CONF
      add_header Cache-Control 'no-store' always;
      #{'add_header Alt-Svc $gate_alt_svc always;' if quic && https_enabled?(item) && item.fetch('http3', true)}
      #{"add_header Strict-Transport-Security \"max-age=31536000#{'; includeSubDomains' if item['hsts_subdomains']}\" always;" if item['hsts'] && https_enabled?(item)}
    CONF
    page = <<~CONF
      location = #{uri} {
        internal;
        #{headers}
        #{if html
            "default_type text/html; add_header Content-Security-Policy \"sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'\" always; alias #{directory}/#{availability_page(item, mode)};"
          else
            "default_type text/plain; return 503 '#{message}';"
          end}
      }
    CONF
    # Rewrite-phase returns in these named locations are safe: only a previously
    # authorized public location can jump here. Never retry a write or send
    # client credentials/body to a second application.
    handler = if action == 'target'
                <<~CONF
                  location @availability_#{mode} {
                    recursive_error_pages on;
                    error_page 502 503 504 =503 #{uri};
                    if ($request_method !~ ^(GET|HEAD)$) { return 503; }
                    #{headers}
                    proxy_http_version 1.1;
                    proxy_intercept_errors off;
                    proxy_connect_timeout 3s;
                    proxy_read_timeout 10s;
                    proxy_send_timeout 10s;
                    proxy_pass_request_headers off;
                    proxy_pass_request_body off;
                    proxy_set_header Content-Length "";
                    proxy_set_header Host $proxy_host;
                    proxy_set_header Connection close;
                    proxy_hide_header Set-Cookie;
                    proxy_hide_header Alt-Svc;
                    proxy_ignore_headers X-Accel-Redirect;
                    proxy_ssl_server_name on;
                    proxy_ssl_verify on;
                    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
                    proxy_cache off;
                    set $gate_proxy_suffix "-http1.1";
                    proxy_pass #{availability_destination(item, mode)};
                  }
                CONF
              elsif mode == 'maintenance'
                <<~CONF
                  location @availability_maintenance {
                    error_page 503 =503 #{uri};
                    return 503;
                  }
                CONF
              else
                ''
              end
    page + handler
  end

  def validate_tuning!(options)
    raise ConfigError, 'Invalid proxy settings' unless options.is_a?(Hash) && (options.keys - TUNING.keys).empty?
    options.each do |key, entry|
      format = case key
               when 'client_max_body_size' then /\A[0-9]{1,9}[kKmMgG]?\z/
               when 'client_body_buffer_size' then /\A[0-9]{1,9}[kKmM]?\z/
               else /\A[0-9]{1,9}(?:ms|s|m|h|d)?\z/
               end
      unless entry.is_a?(Hash) && [true,false].include?(entry['enabled']) && entry['value'].is_a?(String) &&
             format.match?(entry['value'])
        raise ConfigError, "Invalid #{key}. Use a value such as #{TUNING.fetch(key)}."
      end
    end
  end

  def port(value)
    n = Integer(value.to_s, 10)
    raise ConfigError, 'Port must be in 1..65535' unless (1..65_535).cover?(n)
    n
  end

  def host(value, wildcard: false)
    name = value.to_s.downcase
    return IPAddr.new(name).to_s if name.include?(':') && !name.include?('/')
    bare = wildcard ? name.delete_prefix('*.') : name
    raise ConfigError, 'Invalid hostname' unless name.bytesize <= 253 && bare.match?(/\A#{LABEL}(?:\.#{LABEL})*\z/)
    name
  rescue IPAddr::InvalidAddressError
    raise ConfigError, 'Invalid IPv6 address'
  end

  def path(value)
    raise ConfigError, 'Invalid location path' unless SAFE_PATH.match?(value.to_s) && !value.include?('/../')
    value
  end

  # Only the authority goes into server_name. Preserve case in path segments.
  def folder(value)
    path(value)
    if value.include?('//') || value.include?('%') || value.split('/').intersect?(%w[. ..])
      raise ConfigError, 'Use literal folder names without empty or relative segments'
    end
    value
  end

  def sources(item)
    groups = {}
    Array(item['domains']).each do |source|
      name, slash, suffix = source.to_s.partition('/')
      name = host(name, wildcard: true)
      prefix = slash.empty? ? '' : folder("/#{suffix}").delete_suffix('/')
      unless prefix.empty?
        raise ConfigError, 'Source folders require a proxy host' unless item['type'] == 'proxy'
        raise ConfigError, 'Reserved source folder' if prefix.match?(%r{\A/(?:_gate|_nrg|\.well-known/acme-challenge)(?:/|$)})
      end
      prefixes = groups[name] ||= []
      if prefixes.any? { |other| "#{prefix}/".start_with?("#{other}/") || "#{other}/".start_with?("#{prefix}/") }
        raise ConfigError, 'Duplicate or overlapping source paths'
      end
      prefixes << prefix
    end
    raise ConfigError, 'At least one domain is required' if groups.empty?
    groups
  end

  def endpoint(hostname)
    hostname.include?(':') ? "[#{hostname}]" : hostname
  end

  def upstream(record)
    scheme = record.fetch('scheme', 'http')
    raise ConfigError, 'Expected http or https upstream' unless %w[http https].include?(scheme)
    name, separator, suffix = record['target'].to_s.partition('/')
    route = separator.empty? ? '' : path("/#{suffix}")
    "#{scheme}://#{endpoint(host(name))}:#{port(record['port'])}#{route}"
  end

  # The JSON-backed host record needs no schema migration. Legacy and imported
  # hosts default to HTTP/1.1, independently of client-side HTTP/3.
  def upstream_tls?(item)
    https_enabled?(item) && item['scheme'] == 'https' &&
      Array(item['locations']).all? { |route| route.is_a?(Hash) && route['scheme'] == 'https' }
  end

  def upstream_ca(item)
    raw = item.fetch('upstream_ca_pem', '')
    raise ConfigError, 'CA bundle must be PEM text of up to 64 KiB' unless raw.is_a?(String) && raw.bytesize <= 65_536
    return '' if raw.strip.empty?
    blocks = raw.scan(/-----BEGIN CERTIFICATE-----[\r\nA-Za-z0-9+\/=]+-----END CERTIFICATE-----/)
    remainder = raw.dup
    blocks.each { |block| remainder.sub!(block, '') }
    raise ConfigError, 'Enter only CA certificates, not private keys' unless remainder.strip.empty? && blocks.size.between?(1, 16)
    blocks.map do |pem|
      cert = OpenSSL::X509::Certificate.new(pem)
      raise ConfigError, 'Every certificate in the trust bundle must be a CA' unless cert.extensions.any? { |e| e.oid == 'basicConstraints' && e.value.split(',').map(&:strip).include?('CA:TRUE') }
      cert.to_pem
    end.join
  rescue OpenSSL::X509::CertificateError
    raise ConfigError, 'Invalid upstream CA certificate'
  end

  def upstream_ca_filename(pem) = "upstream-ca-#{Digest::SHA256.hexdigest(pem)}.pem"

  def upstream_tls_name(item)
    value = item.fetch('upstream_tls_name', '')
    raise ConfigError, 'Invalid expected certificate DNS name' unless value.is_a?(String)
    return '' if value.empty?
    raise ConfigError, 'Expected certificate name must be a DNS hostname' if value.include?(':')
    host(value)
  end

  def upstream_authority(item)
    value = item.fetch('upstream_host', '')
    raise ConfigError, 'Invalid upstream Host' unless value.is_a?(String)
    value.empty? ? '' : endpoint(host(value))
  end

  def upstream_version(item)
    upstream_authority(item)
    upstream_tls_name(item)
    upstream_ca(item)
    version = item.fetch('upstream_http_version', '1.1')
    raise ConfigError, 'Choose upstream HTTP/1.1, HTTP/2 or HTTP/3' unless UPSTREAM_VERSIONS.key?(version)
    return version if version == '1.1'
    unless upstream_tls?(item)
      raise ConfigError, 'Upstream HTTP/2 and HTTP/3 require HTTPS on the host, destination and all custom locations.'
    end
    version
  end

  def redirect(record)
    code = Integer(record.fetch('redirect_code', 301).to_s, 10)
    url = record['redirect_url'].to_s
    pattern = %r{\A(?:https?|\$scheme)://(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9._-]+)(?::([0-9]+))?(/[a-zA-Z0-9_./~+%?&=@:-]*)?\z}
    match = url.match(pattern)
    raise ConfigError, 'Invalid redirect URL or code' unless match && REDIRECT_CODES.include?(code)
    host(match[1])
    port(match[2]) if match[2]
    # NPM appends the original path and query verbatim, including leading "/".
    url += '$request_uri' if record['preserve_path']
    "return #{code} #{url};"
  end

  def safe_file(file)
    raise ConfigError, 'Unsafe path in configuration' unless file.to_s.match?(%r{\A/[a-zA-Z0-9_./-]+\z})
    file
  end

  def directory
    safe_file(File.join(Store.data, 'nginx'))
  end

  def runtime
    safe_file(RuntimeDirectory.angie(Store.data))
  end

  def http_port
    port(ENV.fetch('NRG_HTTP_PORT', '80'))
  end

  def https_port
    port(ENV.fetch('NRG_HTTPS_PORT', '443'))
  end

  def admin_port
    port(ENV.fetch('NRG_ADMIN_PORT', '81'))
  end

  def metrics_port
    port(ENV.fetch('NRG_METRICS_PORT', '82'))
  end

  # The packaged module is static. Probe the selected binary only once,
  # including after a runtime patch changes its real path.
  def http3_supported?
    cmd = AngieIsolation.command(Store.data)
    binary = cmd.last
    return @http3_enabled if @http3_binary == binary
    output, status = Open3.capture2e(*cmd, '-V', unsetenv_others: true)
    return false unless status.success?
    @http3_enabled = output.split.include?('--with-http_v3_module')
    @http3_binary = binary
    @http3_enabled
  rescue SystemCallError
    false
  end

  # Angie populates $http_host from :authority. If it is absent, use only
  # the local listener port, never an untrusted forwarded port or Origin.
  def authority_map(quic)
    fallback = quic && https_port != 443 ? "$host:#{https_port}" : '$host'
    <<~ANGIE
      map $server_protocol $gate_h3_authority {
        default "";
        "HTTP/3.0" #{fallback};
        "HTTP/3" #{fallback};
      }
      map $http_host $gate_authority {
        default $http_host;
        "" $gate_h3_authority;
      }
    ANGIE
  end

  def validate_streams(streams)
    ports = [http_port, https_port, admin_port, metrics_port]
    raise ConfigError, 'HTTP, HTTPS, management and metrics ports must differ' unless ports.uniq.size == ports.size
    used = {}
    streams.each do |stream|
      {'connection_limit'=>1..352,'client_connection_limit'=>1..352}.each do |key, range|
        raise ConfigError, "Invalid #{key}" if stream.key?(key) && !(stream[key].is_a?(Integer) && range.cover?(stream[key]))
      end
      raise ConfigError, 'Choose a stream connection mode' unless %w[restricted unrestricted].include?(stream.fetch('connection_mode', 'unrestricted'))
      listen = port(stream['incoming_port'])
      raise ConfigError, 'Reserved HTTP, management or metrics port' if ports.include?(listen)
      host(stream['target'])
      port(stream['port'])
      protocols = %w[tcp udp].select { |p| stream[p] }
      raise ConfigError, 'Select TCP or UDP' if protocols.empty?
      protocols.each do |protocol|
        raise ConfigError, "Duplicate #{protocol} listener on #{listen}" if used[[listen, protocol]]
        used[[listen, protocol]] = true
      end
      if stream['stream_tls'] && (!stream['tcp'] || !stream['certificate_id'])
        raise ConfigError, 'Stream TLS requires TCP and a certificate'
      end
      next unless login?(stream)
      host(stream['auth_domain'])
      timeout = Integer(stream.fetch('timeout', 30).to_s)
      raise ConfigError, 'Stream timeout must be positive' unless timeout.positive?
    end
  end

  def stream_socket(stream)
    # Old workers can still accept during a graceful reload. Never let a
    # committed relay route connect to a different candidate upstream.
    route = [Integer(stream.fetch('id')), *StreamControl.route(stream)]
    version = Digest::SHA256.hexdigest(JSON.generate(route))[0, 24]
    "#{runtime}/tls-#{version}.sock"
  end

  def stream_config(streams, monitoring: true)
    items = streams.select { |s| s['stream_tls'] }
    return '' if items.empty?
    servers = items.map do |stream|
      <<~ANGIE
        server {
          listen unix:#{stream_socket(stream)} ssl;
          #{tls(stream.fetch('certificate_id'))}
          ssl_protocols TLSv1.2 TLSv1.3;
          proxy_pass #{endpoint(host(stream['target']))}:#{port(stream['port'])};
          proxy_connect_timeout 5s;
          proxy_timeout 1h;
        }
      ANGIE
    end
    module_path = ENV.fetch('NGINX_STREAM_MODULE', 'builtin')
    <<~ANGIE
      #{"load_module #{safe_file(module_path)};" unless module_path == 'builtin'}
      stream {
        #{'error_log /dev/null emerg;' unless monitoring}
        #{servers.join("\n")}
      }
    ANGIE
  end

  def login?(item)
    ![nil, '', 'none'].include?(item['login'])
  end

  def listen(number, flags = '')
    result = "listen #{number} #{flags};\n"
    result << "listen [::]:#{number} #{flags};\n" unless ENV['NRG_IPV6'] == '0'
    result
  end

  def tls(id, admin: false)
    chain, key = id.nil? && !admin ? Certificates.fallback_paths : Certificates.paths(id)
    <<~ANGIE
      ssl_certificate #{safe_file(chain)};
      ssl_certificate_key #{safe_file(key)};
    ANGIE
  end

  # Local guards must supply a body: private_policy defines error_page at
  # location scope, so a bare return could render Angie's built-in page.
  def challenge(item = nil)
    passthrough = item && item['type'] == 'proxy' && item['acme_passthrough'] == true
    local = <<~ANGIE
      location ^~ /.well-known/acme-challenge/ {
        error_log /dev/null emerg;
        if ($scheme != http) { return 404 'Request failed'; }
        if ($request_method !~ ^(GET|HEAD)$) { return 404 'Request failed'; }
        if ($request_uri !~ "^/[.]well-known/acme-challenge/[A-Za-z0-9_-]{1,256}$") { return 404 'Request failed'; }
        set $gate_acme_route local;
        #{private_policy('proxy')}
        error_page #{HttpChallenge::MISS} #{passthrough ? '= @device_challenge' : '=404 @generic_error'};
        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $host;
        proxy_set_header X-Gate-Scope acme;
        proxy_set_header X-Gate-Passthrough #{passthrough ? 1 : 0};
        proxy_set_header X-Gate-Blocks 1;
        proxy_set_header X-Gate-IP $realip_remote_addr;
        proxy_set_header X-Gate-XFF $http_x_forwarded_for;
        proxy_set_header X-Gate-Real $http_x_real_ip;
        proxy_set_header X-Gate-CF $http_cf_connecting_ip;
        proxy_cache off;
        proxy_ignore_headers X-Accel-Redirect;
        proxy_hide_header Set-Cookie;
        proxy_pass http://gate;
      }
    ANGIE
    return local unless passthrough

    # Only an explicit management miss can jump to this named location.
    # Check the original URI too, so no encoding, query or rewrite can expand
    # this exception into a general-purpose route around host access controls.
    address = endpoint(host(item.fetch('target').partition('/').first))
    local + <<~ANGIE
      location @device_challenge {
        error_log /dev/null emerg;
        if ($scheme != http) { return 404 'Request failed'; }
        if ($request_method !~ ^(GET|HEAD)$) { return 404 'Request failed'; }
        if ($request_uri !~ "^/[.]well-known/acme-challenge/[A-Za-z0-9_-]{1,256}$") { return 404 'Request failed'; }
        set $gate_acme_route device;
        set $gate_proxy_suffix "-http1.1";
        proxy_http_version 1.1;
        proxy_pass http://#{address}:#{port(item.fetch('acme_port', 80))};
        proxy_cache off;
        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $host;
        proxy_ignore_headers X-Accel-Redirect;
        proxy_hide_header Set-Cookie;
        proxy_hide_header X-Gate-Block;
        proxy_hide_header Alt-Svc;
        proxy_redirect off;
      }
    ANGIE
  end

  # Both entry points use the private Puma listener. A console host has
  # already verified the client through auth_request, including Cloudflare.
  def management_backend(console: false)
    <<~ANGIE
      #{private_policy('proxy')}
      proxy_set_header X-Gate-Blocks 1;
      proxy_http_version 1.1;
      proxy_set_header Host $gate_authority;
      proxy_set_header X-Gate-Scope admin;
      proxy_set_header X-Gate-IP #{console ? '$console_ip' : '$realip_remote_addr'};
      #{'proxy_set_header X-Forwarded-For ""; proxy_set_header X-Real-IP ""; proxy_set_header Authorization "";' if console}
      proxy_set_header X-Gate-Location "";
      proxy_set_header X-Gate-Original $request_uri;
      proxy_set_header X-Gate-Check "";
      proxy_set_header X-Forwarded-Proto $scheme;
      proxy_set_header X-Forwarded-Host $gate_authority;
      proxy_set_header Forwarded "";
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection $connection_upgrade;
      proxy_pass http://gate;
    ANGIE
  end

  # Apply the form limit before Angie buffers a request. Keep the larger
  # upload allowance for authenticated backup and certificate operations.
  # Every location on a console host must run the same outer access check.
  def management_locations(item = nil)
    policy = "#{access(item)}\nauth_request_set $console_ip $upstream_http_x_gate_client;" if item
    backend = management_backend(console: !!item)
    locations = %w[/ /login /_gate/].map do |prefix|
      <<~ANGIE
        location #{prefix} {
          #{'client_max_body_size 32k; client_body_buffer_size 32k;' unless prefix == '/'}
          #{policy}
          #{item ? "root #{directory}/empty; try_files /_never_exists @console;" : backend}
        }
      ANGIE
    end.join
    # Keep console sign-in redirects and application errors out of the
    # outer portal's auth_request error handlers.
    locations << "location @console {\n#{backend}}\n" if item
    locations
  end

  # Separate the bodyless Management check from Public browser requests.
  # Checks omit the original method, URI and body, including large uploads.
  def scgi_backend(scope, check: false, redirect: false, selector: nil, basic: false, cookie: '$gate_check_cookie')
    unless scope.match?(/\A(?:hosts|streams):[1-9][0-9]*\z/) || (scope == 'global' && check)
      raise ConfigError, 'Invalid public scope'
    end
    key, name = check ? %w[NRG_CHECK_PORT checks] : %w[NRG_PUBLIC_PORT public]
    if ENV['YSNP_CONTAINER'] && ENV[key]
      raise ConfigError, 'SCGI sockets must be private inside the container'
    end
    # Suppress the implicit HTTP_HOST added by the SCGI module even
    # with request headers disabled. Only the form uses the explicit HOST.
    params = {
      'SCGI'=>'1', 'HTTP_HOST'=>'""', 'GATE_SCOPE'=>scope, 'GATE_CHECK'=>check ? '1' : '0',
      'GATE_IP'=>'$realip_remote_addr', 'GATE_LOCATION'=>selector || '""',
      'SCHEME'=>'$scheme', 'XFF'=>'$http_x_forwarded_for', 'REAL_IP'=>'$http_x_real_ip',
      'CF_IP'=>'$http_cf_connecting_ip'
    }
    params['COOKIE'] = cookie if scope != 'global' && cookie
    if check
      params['GATE_REDIRECT'] = '1' if redirect
      if basic
        params['AUTHORIZATION'] = '$http_authorization'
        params['BASIC_PROMPT'] = '1'
      end
    else
      params['GATE_BLOCKS'] = '1'
      params.merge!('METHOD'=>'$request_method', 'PATH_INFO'=>'$uri', 'HAS_QUERY'=>'$is_args', 'HOST'=>'$gate_authority',
                    'ORIGIN'=>'$http_origin', 'CSRF'=>'$http_x_csrf_token', 'CONTENT_TYPE'=>'$content_type')
    end
    <<~ANGIE
      #{check ? 'scgi_pass_request_body off;' : 'client_max_body_size 32k; client_body_buffer_size 32k;'}
      #{private_policy('scgi') unless check}
      scgi_pass_request_headers off;
      scgi_ignore_headers X-Accel-Redirect;
      scgi_buffering off;
      scgi_buffer_size 16k;
      scgi_buffers 4 16k;
      scgi_cache off;
      scgi_store off;
      scgi_next_upstream off;
      #{params.map { |key, value| "scgi_param #{key} #{value};" }.join("\n      ")}
      scgi_pass #{listener(key, "#{Store.data}/run/#{name}.sock")};
    ANGIE
  end

  # Intercept this status only on our own main-request sockets. Do not
  # intercept backend responses or normal login errors and redirects.
  def private_policy(protocol)
    <<~ANGIE
      #{protocol}_hide_header X-Gate-Block;
      #{protocol}_intercept_errors on;
      error_page #{RequestBlock::INTERNAL} = @gate_blocked;
      error_page 400 414 505 /_nrg/request-error;
      error_page 408 411 413 431 502 504 @generic_error;
      error_page 494 495 496 497 =400 @generic_error;
    ANGIE
  end

  # Defining any error_page in a location cancels error inheritance.
  # Include explicit fallbacks beside per-host authorization overrides.
  # A request-line error can precede URI parsing. Angie cannot enter a
  # named location with an empty URI, so give these errors a fixed URI.
  def errors(except: [], unassigned: false, custom: false)
    statuses = [401, 402, 404, 405, 406, 407, 408, 409, 410, 411, 412, 413,
                415, 416, 417, 421, 422, 423, 424, 425, 426, 428, 429, 431, 451,
                500, 501, 502, 503, 504, 506, 507, 508]
    <<~ANGIE
      error_page 301 302 303 307 308 @generic_redirect;
      #{unassigned ? 'error_page 400 =444 /_nrg/invalid-request;' : ''}
      error_page #{unassigned ? '414 505' : '400 414 505'} #{custom ? '/_nrg/custom-error' : '/_nrg/request-error'};
      #{(custom ? 'error_page 403 /_nrg/custom-forbidden;' : 'error_page 403 = @gate_forbidden;') unless except.include?(403)}
      error_page #{(statuses - except).join(' ')} #{custom ? '/_nrg/custom-error' : '@generic_error'};
      error_page 494 495 496 497 =400 @generic_error;
    ANGIE
  end

  def privacy(unassigned: false, custom_html: nil, item: nil, quic: false)
    if custom_html
      custom_locations = <<~CONF
        location = /_nrg/custom-error {
          internal;
          default_type text/html;
          add_header Cache-Control 'no-store' always;
          add_header Content-Security-Policy "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'" always;
          #{'add_header Alt-Svc $gate_alt_svc always;' if quic && item && https_enabled?(item) && item.fetch('http3', true)}
          #{"add_header Strict-Transport-Security \"max-age=31536000#{'; includeSubDomains' if item['hsts_subdomains']}\" always;" if item && item['hsts'] && https_enabled?(item)}
          alias #{directory}/#{error_filename(custom_html)};
        }
        location = /_nrg/custom-forbidden {
          internal;
          if ($gate_close) { return 444; }
          default_type text/html;
          add_header Cache-Control 'no-store' always;
          add_header Content-Security-Policy "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'" always;
          #{'add_header Alt-Svc $gate_alt_svc always;' if quic && item && https_enabled?(item) && item.fetch('http3', true)}
          #{"add_header Strict-Transport-Security \"max-age=31536000#{'; includeSubDomains' if item['hsts_subdomains']}\" always;" if item && item['hsts'] && https_enabled?(item)}
          alias #{directory}/#{error_filename(custom_html)};
        }
      CONF
    end
    <<~ANGIE
      #{errors(unassigned: unassigned, custom: !!custom_html)}
      #{custom_locations}
      # An early bad request can have no URI and never reach the default
      # site's normal access check. Close locally and label it separately.
      #{'location = /_nrg/invalid-request { internal; set $gate_block invalid_request; return 444; }' if unassigned}
      location = /_nrg/request-error { internal; default_type text/plain; return 200 'Request failed'; }
      location @generic_redirect { default_type text/plain; return 200 'Redirect'; }
      location @generic_error { default_type text/plain; return 200 'Request failed'; }
      location @gate_forbidden {
        if ($gate_close) { return 444; }
        default_type text/plain;
        return 403 'Request failed';
      }
      location @gate_blocked {
        set $gate_block $upstream_http_x_gate_block;
        if ($gate_close) { return 444; }
        default_type text/plain;
        return 403 'Request failed';
      }
    ANGIE
  end

  def metrics_server
    <<~ANGIE
      server {
        #{listen(metrics_port, 'default_server')}
        #{privacy}
        set $gate_log_scope metrics;
        location = /metrics {
          # Keep local rejections neutral without intercepting the exporter's JSON 403.
          if ($request_uri != /metrics) { return 403 'Request failed'; }
          if ($request_method != GET) { return 403 'Request failed'; }
          proxy_pass_request_headers off;
          proxy_pass_request_body off;
          proxy_set_header Content-Length "";
          proxy_set_header X-Gate-Scope metrics;
          #{private_policy('proxy')}
          proxy_set_header X-Gate-Blocks 1;
          proxy_set_header X-Gate-IP $realip_remote_addr;
          proxy_set_header Authorization $http_authorization;
          proxy_pass http://gate/metrics;
        }
        location / { access_log off; return 404; }
      }
    ANGIE
  end

  def management(settings)
    domain = settings['management_domain'].to_s
    <<~ANGIE
      server {
        #{privacy}
        set $gate_log_scope admin;
        #{listen(admin_port, 'ssl default_server')}
        #{tls(settings['management_certificate_id'], admin: true)}
        #{domain.empty? ? '' : "if ($host != #{host(domain)}) { return 421; }"}
        client_max_body_size 100m;
        location = /metrics { return 404; }
        #{management_locations}
      }
    ANGIE
  end

  def default_page(settings)
    content = settings['default_html'].to_s
    raise ConfigError, 'Default HTML is empty or over 256 KiB' unless content.bytesize.between?(1, 262_144)
    "default-#{Digest::SHA256.hexdigest(content)}.html"
  end

  def default_site(settings)
    choice = settings.fetch('default_site', 'block')
    action = case choice
             when '404' then 'return 404;'
             when 'block', '444', '403'
               status = choice == 'block' ? RequestBlock.status(settings) : choice
               "set $gate_block unassigned_host; return #{status};"
             when 'redirect'
               redirect('redirect_code'=>302, 'redirect_url'=>settings['default_redirect_url'])
             when 'html'
               <<~ANGIE
                 default_type text/html;
                 add_header Content-Security-Policy "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'" always;
                 root #{directory};
                 try_files /#{default_page(settings)} =404;
               ANGIE
             when 'welcome'
               'default_type text/html; return 200 "<!doctype html><title>Welcome</title><h1>Welcome</h1>";'
             else
               raise ConfigError, 'Invalid default site'
             end
    guarded_response(action)
  end

  # Native return runs in the rewrite phase before access checks. Keep policy
  # enforcement ahead of even the default and redirect-only responses.
  def guarded_response(action, scope: nil, item: nil, prefixes: [''])
    # An explicit location can replace a host's network rules. Let Angie
    # select the same path on the upgrade request as on the HTTPS request.
    matches = {'/'=>nil}
    routes = item['locations'] if item && item['type'] == 'proxy'
    if routes&.any? { |route| route['access'] }
      routes.each_with_index do |route, index|
        selector = LocationPolicy.selector(item, index + 1)
        mappings(route, prefixes).each { |path, _| matches[path] = selector }
      end
    end
    config = matches.group_by { |_, selector| selector }.map.with_index do |(selector, paths), index|
      uri = index.zero? ? '/_nrg/check' : "/_nrg/check/#{index}"
      check = <<~ANGIE
        location = #{uri} {
          internal;
          #{scgi_backend(scope || 'global', check: true, redirect: !!scope, selector: selector, cookie: nil)}
        }
      ANGIE
      check + paths.map do |path, _|
        <<~ANGIE
          location #{path} {
            auth_request #{uri};
            root #{directory}/empty;
            try_files /_never_exists @reply;
          }
        ANGIE
      end.join
    end.join
    config << "location @reply { #{action} }\n"
  end

  def portal(scope, prefix: '/_gate', cookie: '$http_cookie')
    <<~ANGIE
      location ^~ #{prefix}/ {
        #{scgi_backend(scope, cookie: cookie)}
      }
    ANGIE
  end

  def validate_console!(item)
    names = item['domains']
    unless names.is_a?(Array) && names.size == 1 && names.first.is_a?(String) && !names.first.match?(%r{[*/]})
      raise ConfigError, 'Use one exact hostname for the management console.'
    end
    name = host(names.first)
    unless Array(item['manager_ids']).empty? && item.fetch('locations', []) == [] && item['advanced'].to_s.strip.empty?
      raise ConfigError, 'Remove managers, custom locations and directives before selecting the management console.'
    end
    name
  end

  # Only the optional outer sign-in receives these two cookies. Management
  # session and CSRF cookies never need to enter the outer sign-in form.
  def console_cookie_maps(id)
    session = "__Host-s_#{Digest::SHA256.hexdigest("hosts:#{id}")[0,12]}"
    <<~ANGIE
      map $http_cookie $outer_session_#{id} {
        default "";
        "~(?:^|; *)(#{session}=[A-Za-z0-9_-]{43})(?:;|$)" $1;
      }
      map $http_cookie $outer_csrf_#{id} {
        default "";
        "~(?:^|; *)(__Host-nrg_access=[a-f0-9]{64})(?:;|$)" $1;
      }
    ANGIE
  end

  def console_locations(item, scope)
    id = Integer(item['id'])
    cookie = login?(item) ? %Q("$outer_session_#{id}; $outer_csrf_#{id}") : nil
    <<~ANGIE
      client_max_body_size 100m;
      location = /api { return 404; }
      location ^~ /api/ { return 404; }
      location = /metrics { return 404; }
      location = /_gate/setup { return 404; }
      #{portal(scope, prefix: '/_access', cookie: cookie) if cookie}
      location = /_nrg/check {
        internal;
        #{scgi_backend(scope, check: true, selector: LocationPolicy.selector(item, 0), basic: item['login'] == 'basic', cookie: cookie)}
      }
      location @login { return 303 /_access/login; }
      location @denied {
        if ($gate_close) { return 444; }
        #{basic_prompt}
        if ($gate_redirect = change) { return 303 /_access/login; }
        return 403;
      }
      #{management_locations(item)}
    ANGIE
  end

  def basic_prompt
    <<~ANGIE
      if ($gate_redirect = prompt) {
        add_header WWW-Authenticate 'Basic realm="Restricted", charset="UTF-8"' always;
        return 401 'Request failed';
      }
    ANGIE
  end

  def access(item, uri: '/_nrg/check', inherit: true, extra_errors: [], custom: false)
    # A rewrite-phase "return" would skip the access phase. For redirects
    # and 404s, try_files jumps to the final handler *after* authorization.
    basic = item['login'] == 'basic'
    gui = login?(item) && !basic
    <<~ANGIE
      auth_request #{uri};
      #{"auth_delay #{Integer(Store.settings.fetch('login_delay', 5)).clamp(2, 60)}s;" if basic}
      recursive_error_pages on;
      #{errors(except: (gui ? [401, 403] : [403]) + extra_errors, custom: custom)}
      auth_request_set $gate_visitor $upstream_http_x_gate_visitor;
      auth_request_set $gate_auth_status $upstream_status;
      auth_request_set $gate_block $acl_reason;
      auth_request_set $backend_cookie $gate_clean_cookie;
      auth_request_set $gate_redirect $upstream_http_x_gate_redirect;
      #{gui ? 'error_page 401 = @login;' : ''}
      #{if inherit
          'error_page 403 = @denied;'
        elsif basic
          'error_page 403 = @basic_denied;'
        else
          custom ? 'error_page 403 /_nrg/custom-forbidden;' : 'error_page 403 = @gate_forbidden;'
        end}
    ANGIE
  end

  # proxy_pass with a URI replaces the matched prefix after authorization.
  # An exact location avoids the implicit 301 for a slashless source.
  def mappings(route, prefixes)
    destination = upstream(route)
    relative = path(route['path'])
    has_folder = route['target'].include?('/')
    folder('/' + route['target'].partition('/').last) if has_folder && relative == '/'
    directory_uri = destination.delete_suffix('/') + '/'
    prefixes.flat_map do |prefix|
      if relative != '/'
        # Keep custom locations relative to the mount, including their ACL.
        target = prefix.empty? || has_folder ? destination : destination + relative
        [[prefix + relative, target]]
      elsif prefix.empty?
        [['/', has_folder ? directory_uri : destination]]
      else
        [["= #{prefix}", has_folder ? destination : directory_uri], ["#{prefix}/", directory_uri]]
      end
    end
  end

  # A separate pool per host/route avoids sharing an authenticated or TLS
  # connection across destinations. Start with HTTP/1.1 and plain HTTP only:
  # HTTPS session verification and custom Host/SNI/redirect semantics must
  # not change as an incidental result of enabling connection reuse.
  def validate_keepalive!(item, settings = Store.settings)
    %w[proxy_request_buffering upstream_keepalive].each do |key|
      raise ConfigError, "Invalid #{key}" if item.key?(key) && ![true, false].include?(item[key])
    end
    return unless item['upstream_keepalive']
    routes = Array(item['locations'])
    unless item['type'] == 'proxy' && upstream_version(item) == '1.1' &&
           item['scheme'] == 'http' && routes.all? { |r| r['scheme'] == 'http' } &&
           item['proxy_redirect'] == false &&
           [settings['advanced_http'], item['advanced'], *routes.map { |r| r['advanced'] }].all? { |raw| RuntimeDirectory.without_comments(raw.to_s).strip.empty? } &&
           !item['forward_auth'] && routes.none? { |r| LocationPolicy.policy(r)&.dig('forward_auth') }
      raise ConfigError, 'Upstream keepalive requires HTTP/1.1, HTTP destinations, proxy redirects off, no forwarded Authorization and no custom Angie directives.'
    end
  end

  def pool_name(item, index)
    "ysnp_pool_#{Integer(item['id'])}_#{index}"
  end

  def pool_configs(hosts, settings)
    pools = []
    hosts.select { |h| h['type'] == 'proxy' }.each do |item|
      validate_keepalive!(item, settings)
      next unless item['upstream_keepalive'] && !item['maintenance_enabled']
      routes = Array(item['locations'])
      indexed = routes.each_with_index.map { |route, i| [route, i + 1] }
      indexed << [item, 0] unless routes.any? { |r| r['path'] == '/' }
      indexed.each do |route, index|
        authority = upstream(route).delete_prefix('http://').split('/', 2).first
        pools << "upstream #{pool_name(item, index)} { server #{authority}; keepalive #{KEEPALIVE_CONNECTIONS}; keepalive_timeout 15s; keepalive_requests 100; }"
      end
    end
    raise ConfigError, "At most #{KEEPALIVE_MAX_POOLS} upstream keepalive pools are supported" if pools.size > KEEPALIVE_MAX_POOLS
    pools.join("\n")
  end

  def pooled_target(item, target, index)
    return target unless item['upstream_keepalive']
    _, separator, suffix = target.delete_prefix('http://').partition('/')
    "http://#{pool_name(item, index)}#{separator}#{suffix}"
  end

  def proxy_settings(item, route)
    options = item['tuning']
    validate_tuning!(options) if options
    directives = {}
    %w[proxy_redirect proxy_buffering proxy_request_buffering].each do |key|
      directives[key] = 'off' if item[key] == false
    end
    if options
      options.each { |key, entry| directives[key] = entry['value'] if entry['enabled'] }
    else
      directives['proxy_read_timeout'] = item['websockets'] ? '3600s' : '60s'
    end
    # Preserve explicit server and custom location directives. Duplicating
    # a scalar in the same Angie location would prevent the reload.
    [item['advanced'], route['advanced']].each do |raw|
      next if raw.to_s.empty?
      each_directive(raw) { |name| directives.delete(name) }
    end
    directives.map { |key, value| "#{key} #{value};" }.join("\n      ")
  end

  def location(item, route, index, prefixes, version, acl, custom: false)
    policy = index.zero? ? nil : LocationPolicy.policy(route)
    effective = policy || item
    uri = "/_nrg/check/#{index}"
    scope = "hosts:#{Integer(item['id'])}"
    selector = LocationPolicy.selector(item, index)
    upgrade = item['websockets']
    # Select the transport in place. A second location would risk changing
    # URI replacement, auth_request, custom policy or upstream TLS settings.
    mixed = upgrade && version != '1.1'
    upgrade_header = mixed ? '$gate_ws_upgrade' : (upgrade ? '$http_upgrade' : '""')
    connection_header = if mixed
                          '$gate_ws_connection'
                        elsif upgrade
                          item['upstream_keepalive'] ? '$pool_connection_upgrade' : '$connection_upgrade'
                        else
                          '""'
                        end
    authority = index.zero? ? upstream_authority(item) : ''
    exception = item['upstream_insecure'] == true && item['upstream_verify'] == false
    verify = route['scheme'] == 'https' && (exception ? !index.zero? : version != '1.1' || item['upstream_verify'] == true)
    # A custom route may point to a different TLS identity. Never override
    # its certificate name with the primary host's expected DNS name.
    expected_name = index.zero? ? upstream_tls_name(item) : ''
    ca = verify ? upstream_ca(item) : ''
    trust = ca.empty? ? '/etc/ssl/certs/ca-certificates.crt' : "#{directory}/#{upstream_ca_filename(ca)}"
    check = <<~ANGIE
      location = #{uri} {
        internal;
        # Only the public location enforces upload size. This check receives no body.
        client_max_body_size 0;
        #{acl&.check(item, effective, index)}
        #{scgi_backend(scope, check: true, selector: selector, basic: effective['login'] == 'basic')}
      }
    ANGIE
    if item['maintenance_enabled']
      return check + mappings(route, prefixes).map do |match, _|
        <<~CONF
          location #{match} {
            #{access(effective, uri: uri, inherit: policy.nil?, custom: custom)}
            root #{directory}/empty;
            try_files /_never_exists @availability_maintenance;
          }
        CONF
      end.join
    end
    offline = availability_action(item, 'offline')
    recovery = case offline
               when 'target' then 'error_page 502 504 = @availability_offline; proxy_intercept_errors off;'
               when 'html' then 'error_page 502 504 =503 /_nrg/availability-offline; proxy_intercept_errors off;'
               else ''
               end
    check + mappings(route, prefixes).map do |match, target|
      <<~ANGIE
        location #{match} {
          #{access(effective, uri: uri, inherit: policy.nil?, extra_errors: recovery.empty? ? [] : [502, 504], custom: custom)}
          #{recovery}
          proxy_pass #{pooled_target(item, target, index)};
          proxy_http_version #{version};
          set $gate_proxy_suffix "-http#{version}";
          #{'if ($gate_ws_upgrade) { proxy_http_version 1.1; set $gate_proxy_suffix "-http1.1"; }' if mixed}
          proxy_set_header Host #{authority.empty? ? '$forward_host' : authority};
          proxy_set_header X-Forwarded-Host $forward_host;
          proxy_set_header X-Forwarded-Proto $scheme;
          proxy_set_header X-Forwarded-Scheme $scheme;
          proxy_set_header X-Forwarded-For $gate_client_ip;
          proxy_set_header X-Real-IP $gate_client_ip;
          proxy_set_header Forwarded "";
          proxy_set_header Upgrade #{upgrade_header};
          proxy_set_header Connection #{connection_header};
          proxy_set_header Cookie $backend_cookie;
          proxy_set_header X-Gate-Scope "";
          proxy_set_header X-Gate-IP "";
          proxy_set_header X-Gate-Original "";
          proxy_set_header X-Gate-Check "";
          proxy_set_header X-Gate-Location "";
          proxy_set_header X-Gate-Visitor "";
          proxy_set_header X-Gate-Block "";
          proxy_set_header X-Gate-Blocks "";
          proxy_hide_header X-Gate-Block;
          proxy_hide_header Alt-Svc;
          proxy_set_header Authorization #{effective['forward_auth'] ? '$http_authorization' : '""'};
          proxy_ignore_headers X-Accel-Redirect;
          proxy_ssl_server_name on;
          #{'proxy_ssl_verify on;' if verify}
          #{'proxy_ssl_verify off;' if exception && index.zero? && route['scheme'] == 'https'}
          #{"proxy_ssl_name #{expected_name};" if route['scheme'] == 'https' && !expected_name.empty? && (verify || exception)}
          #{'proxy_ssl_session_reuse off;' if verify}
          #{"proxy_ssl_trusted_certificate #{trust}; proxy_ssl_verify_depth 4;" if verify}
          #{proxy_settings(item, route)}
          #{item['cache'] ? 'expires $asset_age;' : ''}
          #{RamEvents.directives(route['advanced'])}
        }
      ANGIE
    end.join
  end

  def locations(item, prefixes = [''], acl = nil, custom: false)
    case item['type']
    when 'proxy'
      version = upstream_version(item)
      routes = Array(item['locations'])
      blocks = routes.each_with_index.map { |r, i| location(item, r, i + 1, prefixes, version, acl, custom: custom) }
      unless routes.any? { |r| r['path'] == '/' }
        blocks << location(item, item.merge('path' => '/', 'advanced' => ''), 0, prefixes, version, acl, custom: custom)
      end
      unless prefixes.include?('')
        blocks << 'location / { return 404; }'
        if login?(item) && item['login'] != 'basic'
          blocks << <<~ANGIE
            location = / {
              #{access(item, custom: custom)}
              root #{directory}/empty;
              try_files /_never_exists @source;
            }
            location @source { return 302 #{prefixes.first}/; }
          ANGIE
        end
      end
      blocks.join("\n")
    when 'redirect', 'dead'
      response = item['type'] == 'dead' ? 'return 404;' : redirect(item)
      <<~ANGIE
        location / {
          #{access(item, custom: custom)}
          root #{directory}/empty;
          try_files /_never_exists @destination;
        }
        location @destination { #{response} }
      ANGIE
    else
      raise ConfigError, 'Unknown host type'
    end
  end

  # NPM snippets commonly use these aliases inside headers and rewrites.
  # Only validated values may be interpolated into the Angie configuration.
  def compatibility_variables(item)
    return unless item['type'] == 'proxy' && !item['target'].to_s.empty?
    upstream(item)
    server = endpoint(host(item['target'].to_s.split('/').first))
    <<~ANGIE
      set $forward_scheme #{item.fetch('scheme', 'http')};
      set $server #{server};
      set $port #{port(item['port'])};
    ANGIE
  end

  def requires_https?(item)
    item['type'] == 'management' || login?(item) || item['force_ssl'] ||
      (item['type'] == 'proxy' && Array(item['locations']).any? do |route|
        route.is_a?(Hash) && route['access'].is_a?(Hash) && route['access']['login'] == 'basic'
      end)
  end

  # A fallback certificate is served only when the host requires HTTPS.
  # The client connection is independent of every upstream scheme.
  def https_enabled?(item)
    !!(item['certificate_id'] || requires_https?(item))
  end

  # Use a public source, never the private upstream or redirect destination.
  def public_host_url(item)
    source = Array(item['domains']).find { |entry| entry.is_a?(String) && !entry.start_with?('*.') }
    return unless source
    name, slash, suffix = source.partition('/')
    address = endpoint(host(name))
    prefix = slash.empty? ? '' : folder("/#{suffix}")
    secure = https_enabled?(item)
    scheme, number, standard = secure ? ['https', https_port, 443] : ['http', http_port, 80]
    "#{scheme}://#{address}#{":#{number}" unless number == standard}#{prefix}"
  rescue ConfigError
    # Inactive imports can contain invalid addresses awaiting review.
    nil
  end

  # Keep exact names in the QUIC virtual host table even when disabled,
  # so a wildcard cannot claim their traffic. Also reject cross-authority
  # requests that reuse an existing HTTP/3 connection.
  def http3_listener(item)
    config = listen(https_port, 'quic')
    if item.fetch('http3', true)
      config << "http3 on;\nadd_header Alt-Svc $gate_alt_svc always;\n"
    else
      config << "http3 off;\nif ($http3) { return 421; }\n"
    end
  end

  def native_monitoring?(settings)
    settings.fetch('monitoring_enabled', true) && settings.fetch('native_metrics', true)
  end

  def native_zone(scope, enabled)
    return '' unless enabled
    # Fixed generated IDs, never Host headers, paths or client addresses.
    <<~CONF
      status_zone #{scope};
      metric ysnp_protocol $event_protocol=1 on=end;
      metric ysnp_totals #{scope}_$ysnp_class=1 on=end;
      metric ysnp_totals #{scope}_bytes=$body_bytes_sent on=end;
      metric ysnp_totals #{scope}_received=$request_length on=end;
      metric ysnp_totals #{scope}_timed_count=$ysnp_timed_count on=end;
      metric ysnp_totals #{scope}_timed_seconds=$ysnp_timed_seconds on=end;
      metric ysnp_totals $ysnp_standing_open=1 on=response;
      metric ysnp_totals $ysnp_standing_close=1 on=end;
      metric ysnp_latency_v2 $ysnp_duration_metric=$request_time on=end;
      metric ysnp_latency_v2 $ysnp_origin=$ysnp_last_time on=end;
      metric ysnp_totals $ysnp_failure=1 on=end;
    CONF
  end

  # Classify only successful, recognizable long-lived HTTP responses. The
  # maps are lazy: ordinary errors and requests never need content-type
  # parsing beyond this fixed classification. TCP/UDP are already separate.
  def latency_classification
    <<~'CONF'
      map $http_upgrade $ysnp_upgrade_kind { websocket websocket; default stream; }
      map $sent_http_content_type $ysnp_stream_type {
        default "";
        text/event-stream stream;
        multipart/x-mixed-replace stream;
        "~*^(?:text/event-stream|multipart/x-mixed-replace)[[:space:]]*;" stream;
      }
      map $request_method $ysnp_success_stream { HEAD ""; CONNECT stream; default $ysnp_stream_type; }
      map $status $ysnp_long_lived {
        default "";
        101 $ysnp_upgrade_kind;
        204 "";
        205 "";
        ~^2 $ysnp_success_stream;
      }
      map $ysnp_long_lived $ysnp_is_long_lived { "" 0; default 1; }
    CONF
  end

  def native_config(count)
    # Nine keys per scope, with room for allocator overhead and retired IDs.
    size = 512
    size *= 2 while size < count * 4
    <<~'CONF'.sub('SIZE', size.to_s)
      metric_zone ysnp_protocol:512k count;
      metric_zone ysnp_totals:SIZEk gauge;
      metric_complex_zone ysnp_latency_v2:512k {
        hist histogram 0.001 0.005 0.01 0.025 0.05 0.1 0.25 0.5 1 2.5 5 10 30 60 inf;
        sum gauge;
      }
      map $status $ysnp_class { ~^1 info; ~^2 success; ~^3 redirect; ~^4 client_errors; default server_errors; }
      map $ysnp_long_lived $ysnp_timed_count { "" 1; default 0; }
      map $ysnp_long_lived $ysnp_timed_seconds { "" $request_time; default 0; }
      # Only fixed keys are used; ordinary requests skip both counter writes.
      # Evaluate the classification when response headers are prepared, not
      # when the tunnel closes. The same cached result is used at request end.
      map $ysnp_long_lived $ysnp_standing_open {
        default "";
        websocket standing_websocket_opened;
        stream standing_stream_opened;
      }
      map $ysnp_long_lived $ysnp_standing_close {
        default "";
        websocket standing_websocket_closed;
        stream standing_stream_closed;
      }
      map $ysnp_long_lived $ysnp_duration_metric { "" request; default ""; }
      map $upstream_response_time $ysnp_last_time {
        default "";
        "~(?<ysnp_seconds>[0-9]+[.][0-9]+)$" $ysnp_seconds;
      }
      map $ysnp_long_lived $ysnp_origin { "" $ysnp_timed_origin; default ""; }
      map $ysnp_last_time $ysnp_timed_origin { "" ""; default upstream; }
      map "$upstream_status:$upstream_header_time" $ysnp_failure {
        default "";
        "~(502|504):.*-$" failures;
      }
    CONF
  end

  def server(item, names, stream: false, prefixes: [''], quic: false, native: false, acl: nil, custom_html: nil)
    id = Integer(item['id'])
    scope = "#{stream ? 'streams' : 'hosts'}:#{id}"
    console = !stream && item['type'] == 'management'
    LocationPolicy.validate!(item, references: false) if item['type'] == 'proxy'
    validate_availability!(item) if item['type'] == 'proxy'
    force = stream || requires_https?(item)
    secure = stream || https_enabled?(item)
    # Explicit Force SSL follows NPM. An implicit portal upgrade retains the method.
    upgrade_code = item['force_ssl'] ? 301 : 308
    secure_port = https_port == 443 ? '' : ":#{https_port}"
    hsts = item['hsts'] && secure
    exploits = <<~'ANGIE'
      if ($args ~* "(union.+select|base64_decode|proc/self/environ|(%3c|<)script|=\.\./|=https?://)") { return 403; }
      if ($uri ~* "/(\.env|\.git|\.svn)(/|$)") { return 403; }
    ANGIE
    plain = <<~ANGIE if force
      server {
        #{listen(http_port)}
        set $gate_log_scope #{console ? 'admin' : scope};
        #{native_zone(scope.tr(':', '_'), native && !console)}
        server_name #{names};
        #{privacy(custom_html: custom_html, item: item, quic: quic)}
        #{challenge(item)}
        #{guarded_response("return #{upgrade_code} https://$host#{secure_port}$request_uri;", scope: scope, item: item, prefixes: prefixes)}
      }
    ANGIE
    config = <<~ANGIE
      server {
        #{listen(http_port) unless force}
        set $gate_log_scope #{console ? 'admin' : scope};
        #{native_zone(scope.tr(':', '_'), native && !console)}
        server_name #{names};
        #{privacy(custom_html: custom_html, item: item, quic: quic)}
        #{challenge(force ? nil : item)}
        #{listen(https_port, 'ssl') if secure}
        #{http3_listener(item) if secure && quic}
        #{tls(item['certificate_id']) if secure}
        #{'http2 on;' if secure && (item.fetch('http2', !stream) || (!stream && item.fetch('http3', true)))}
        #{"add_header Strict-Transport-Security \"max-age=31536000#{'; includeSubDomains' if item['hsts_subdomains']}\" always;" if hsts}
        #{exploits if item['block_exploits']}
        location ^~ /_nrg/ { return 404; }
        #{login?(item) ? portal(scope) : 'location ^~ /_gate/ { return 404; }' unless console}
    ANGIE
    if stream
      config << guarded_response('return 303 /_gate/stream;', scope: scope)
    elsif console
      config << console_locations(item, scope)
    else
      config << <<~ANGIE
        location = /_nrg/check {
          internal;
          #{scgi_backend(scope, check: true, basic: item['login'] == 'basic')}
        }
        location @login { return 303 /_gate/login; }
        location @basic_denied {
          if ($gate_close) { return 444; }
          #{basic_prompt}
          #{custom_html ? 'recursive_error_pages on; error_page 403 /_nrg/custom-forbidden;' : ''}
          return 403;
        }
        location @denied {
          if ($gate_close) { return 444; }
          #{basic_prompt}
          if ($gate_redirect = change) { return 303 /_gate/login; }
          #{custom_html ? 'recursive_error_pages on; error_page 403 /_nrg/custom-forbidden;' : ''}
          return 403;
        }
        #{compatibility_variables(item)}
        #{RamEvents.directives(item['advanced'])}
        #{locations(item, prefixes, acl, custom: !!custom_html)}
        #{availability_config(item, quic: quic) if item['type'] == 'proxy'}
      ANGIE
    end
    (force ? plain : '') + config + "}\n"
  end

  def listener(key, socket)
    ENV[key] ? "127.0.0.1:#{port(ENV[key])}" : "unix:#{socket}"
  end

  # Only an HTTP-wide directive replaces the default. Ignore comments,
  # quoted parameters and overrides inside server or location blocks.
  def http_proxy_defaults(text)
    defaults = {
      'proxy_max_temp_file_size' => 0,
      'proxy_headers_hash_max_size' => 1024,
      'proxy_headers_hash_bucket_size' => 128
    }
    each_directive(text) { |name| defaults.delete(name) }
    defaults.map { |name, value| "#{name} #{value};" }.join("\n    ")
  end

  def each_directive(text)
    depth = 0
    start = true
    text.scan(/#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\\.|[{};]|[^\s#{};"'\\]+/) do |token|
      next if token.start_with?('#')
      yield token if depth.zero? && start
      depth += 1 if token == '{'
      depth -= 1 if token == '}'
      start = token == ';' || token == '}'
    end
  end
  private :http_proxy_defaults, :each_directive

  # Angie string map keys ignore case. An anchored, quoted regexp keeps
  # paths exact, including case and trailing slashes. Only the matching
  # service evaluates its map, and only after the common path filter.
  def allowed_path_map(variable, paths)
    entries = paths.each_slice(8).map do |batch|
      literals = batch.map { |path| "\\Q#{path}\\E" }.join('|')
      %Q("~^(?:#{literals})$" $event_path;)
    end
    <<~MAP
      map $event_path #{variable} {
        default "";
        #{entries.join("\n  ")}
      }
    MAP
  end
  private :allowed_path_map

  def access_logging(settings, events_dir)
    return "error_log /dev/null emerg;\naccess_log off;" unless settings.fetch('monitoring_enabled', true)
    log_all = RamEvents.normalize(settings)['access_log'] != false
    overrides = []
    overrides << '~^default$ 1;' if !log_all && LogFiles.persist?(settings, 'persist_unassigned_http')
    destinations = []
    allowed_maps = []
    %w[hosts streams].each do |kind|
      Store.all(kind).each do |item|
        RamEvents.normalize(item)
        persist = LogFiles.persist?(item)
        if persist
          mode = AccessURL.mode(item)
          suffix = case mode
                   when 'sanitized' then '$event_path'
                   when 'allowlist'
                     variable = "$event_path_#{kind}_#{Integer(item['id'])}"
                     allowed_maps << allowed_path_map(variable, item['access_log_paths'])
                     variable
                   end
          destinations << %Q(#{kind}:#{item['id']} "$scheme://$forward_host#{suffix}";) unless mode == 'disabled'
        end
        details = persist || (log_all && item['access_log'] != false)
        overrides << "#{kind}:#{item['id']} #{details ? 1 : 0};" if details != log_all
      end
    end
    unless destinations.empty?
      # Bound the original path before looking for markers. Never pass
      # arguments, encoded delimiters or ACME contents to the RAM log.
      url_maps = <<~MAP
        map $request_uri $event_input {
          default /[redacted];
          ~*^/+[.]well-known/+acme-challenge /.well-known/acme-challenge/[redacted];
          "~^(?<gate_access_path>/[a-zA-Z0-9._~+/,:!=-]{0,1023})(?:[?]|$)" $gate_access_path;
        }
        map $event_input $event_path {
          default $event_input;
          /[redacted] /[redacted];
          /.well-known/acme-challenge/[redacted] /.well-known/acme-challenge/[redacted];
          "~*^(?<gate_log_prefix>.*?#{AccessURL.markers(settings, angie: true)})" "$gate_log_prefix/[redacted]";
        }
        #{allowed_maps.join}map $gate_log_scope $scoped_event_url {
          default "";
          #{destinations.join("\n  ")}
        }
        # A wildcard server can also accept a malformed Host header.
        map $forward_host $assigned_url {
          default "";
          "~^#{AccessURL::ADDRESS.source}$" $scoped_event_url;
        }
      MAP
    end
    if LogFiles.persist?(settings, 'persist_unassigned_http')
      # Evaluate $host only for the default site. Never use the raw Host header.
      url_maps = <<~MAP
        #{url_maps}map $host $unassigned_name {
          default /;
          "~^#{AccessURL::REQUEST_HOST.source.gsub('\\') { '\\\\' }}$" $host;
        }
        map $gate_log_scope $event_url {
          default #{destinations.empty? ? '""' : '$assigned_url'};
          ~^default$ $unassigned_name;
        }
      MAP
      url_field = ',"url":"$event_url"'
    elsif !destinations.empty?
      url_field = ',"url":"$assigned_url"'
    end
    <<~ANGIE
        # Select the incoming protocol once in Angie. Keep $scheme for
        # URLs, access checks and forwarded headers.
        map $server_protocol $event_protocol {
          "HTTP/2.0" http2;
          "HTTP/2" http2;
          "HTTP/3.0" http3;
          "HTTP/3" http3;
          default $scheme;
        }
        map $server_protocol $log_protocol {
          "HTTP/1.1" "${scheme}1.1";
          default $event_protocol;
        }
        # Only a final upstream response with headers confirms a proxy exchange.
        map $upstream_header_time $log_proxy_suffix {
          default "";
          ~[0-9]$ $gate_proxy_suffix;
        }
        map $gate_block $event_block {
          default "";
          #{RequestBlock::REASONS.map { |name| "#{name} #{name};" }.join(' ')}
        }
        map $event_block $block_event { "" 0; default 1; }
        map "$gate_log_scope:$uri" $event_needed {
          default 1;
          "admin:/metrics" 0;
          "admin:/monitoring/live" $block_event;
          "metrics:/metrics" $block_event;
        }
        map $gate_log_scope $event_details {
          default #{log_all ? 1 : 0};
          #{overrides.join(" ")}
        }
        map $event_details $event_ip { default ""; 1 $gate_client_ip; }
        map $event_details $event_method { default ""; 1 $request_method; }
        # Only inspect upstream timings for gateway errors. A dash for the
        # final attempt means Angie received no complete response headers.
        map $upstream_header_time $missing_headers {
          default 0;
          ~-$ 1;
        }
        map $status $gateway_failure {
          default 0;
          502 $missing_headers;
          504 $missing_headers;
        }
        # Only evaluate the response source on errors. A local gateway
        # failure has no complete upstream headers, even with a 502 status.
        map $upstream_header_time $response_source {
          default upstream;
          "" angie;
          ~-$ angie;
        }
        map $gate_auth_status $checked_source {
          401 access-denied;
          403 access-denied;
          default $response_source;
        }
        map $event_block $block_source {
          "" $checked_source;
          unassigned_host angie;
          invalid_request angie;
          default access-denied;
        }
        map $status $error_source {
          default "";
          403 $block_source;
          444 $block_source;
          200 "";
          204 "";
          301 "";
          302 "";
          304 "";
          499 angie;
          ~^[45] $checked_source;
        }
        # Only the final handler can identify a proof. Keep policy and
        # transport failures on the existing error path.
        map $gate_acme_route $log_source {
          default $error_source;
          local $acme_local_source;
          device $acme_device_source;
        }
        map $status $acme_local_source {
          default $error_source;
          200 acme-ruby;
          404 acme-missing;
        }
        map $log_proxy_suffix $acme_device_source {
          default $error_source;
          -http1.1 acme-passthrough;
        }
        #{url_maps}log_format safe escape=json '{"scope":"$gate_log_scope","ip":"$event_ip","time":"$msec","method":"$event_method","bytes":$body_bytes_sent,"duration":$request_time,"status":$status#{url_field},"gateway":$gateway_failure,"received":$request_length,"source":"$log_source","scheme":"$log_protocol$log_proxy_suffix","block":"$event_block","long_lived":$ysnp_is_long_lived}';
        access_log #{events_dir}/access.log safe#{RamEvents.active? ? ' buffer=32k flush=500ms' : ''} if=$event_needed;
    ANGIE
  end
  private :access_logging

  def preview(version: 'preview')
    settings = performance_settings!(Store.settings)
    global_error_html = error_html(settings)
    monitoring = settings.fetch('monitoring_enabled', true)
    native = native_monitoring?(settings)
    events_dir = safe_file(Logbook.directory)
    restricted = settings['management_domain'].to_s.downcase
    domains = []
    console_maps = []
    servers = []
    streams = Store.all('streams').select { |s| s.fetch('enabled', true) }
    validate_streams(streams)
    portals = streams.select { |s| login?(s) }
    hosts = Store.all('hosts').select { |item| item.fetch('enabled', true) }
    if hosts.any? { |h| h['type'] == 'proxy' && h['upstream_http_version'] == '3' } && !http3_supported?
      raise ConfigError, 'This Angie build does not support HTTP/3 upstreams.'
    end
    quic = (portals.any? { |s| s.fetch('http3', true) } ||
            hosts.any? { |h| h.fetch('http3', true) && https_enabled?(h) }) && http3_supported?
    portals.each do |stream|
      name = host(stream['auth_domain'])
      domains << name
      servers << server(stream, name, stream: true, quic: quic, native: native)
    end
    acl = NativeAccess.new(settings, "#{directory}/acl-#{version}") if version.match?(/\A[a-f0-9]{24}\z/)
    hosts.each do |item|
      if item['type'] == 'management'
        name = validate_console!(item)
        unless restricted.empty? || restricted == name
          raise ConfigError, 'The console host must match the management hostname in Settings.'
        end
        console_maps << console_cookie_maps(Integer(item['id'])) if login?(item)
      end
      groups = sources(item)
      if item['type'] != 'management' && groups.key?(restricted)
        raise ConfigError, 'Duplicate domain'
      end
      domains.concat(groups.keys)
      groups.keys.group_by { |name| groups[name] }.each do |prefixes, names|
        servers << server(item, names.join(' '), prefixes: prefixes, quic: quic, native: native, acl: acl, custom_html: item['type'] == 'management' ? nil : error_html(item, global: settings))
      end
    end
    if domains.uniq.size != domains.size || streams.any? { |s| login?(s) && host(s['auth_domain']) == restricted }
      raise ConfigError, 'Duplicate domain'
    end
    advanced_http = RamEvents.directives(settings['advanced_http'])
    pools = pool_configs(hosts, settings)
    config = <<~ANGIE
      load_module #{safe_file(ENV.fetch('NGINX_HEADERS_MODULE', '/usr/lib/angie/modules/ngx_http_headers_more_filter_module.so'))};
      #{stream_config(streams, monitoring: monitoring)}
      #{'user root root;' if Process.euid.zero? && ENV['YSNP_CONTAINER'] == '1'}
      worker_processes #{workers(settings)};
      pid #{runtime}/nginx.pid;
      error_log stderr #{monitoring ? 'warn' : 'emerg'};
      events { worker_connections 2048; }
      http {
        server_tokens off;
        more_clear_headers 'Server' 'X-Angie' 'X-Angie-*' 'X-Nginx' 'X-Nginx-*'
                           'X-Powered-By' 'X-AspNet-Version' 'X-AspNetMvc-Version' 'X-Runtime'
                           'X-Generator' 'X-Backend-Server' 'X-Server' 'X-Server-Version' 'X-Drupal-Cache'
                           'X-Drupal-Dynamic-Cache' 'X-Varnish' 'Via' 'X-Puma-Worker' 'X-Application-Version'
                           'X-Framework' 'X-Version' 'X-Backend' 'X-Served-By' 'X-Cache-Hits' 'Server-Timing';
        client_body_temp_path #{events_dir}/body;
        proxy_temp_path #{events_dir}/proxy;
        #{http_proxy_defaults(advanced_http)}
        fastcgi_temp_path #{events_dir}/fastcgi;
        uwsgi_temp_path #{events_dir}/uwsgi;
        scgi_temp_path #{events_dir}/scgi;
        map_hash_bucket_size 128;
        #{latency_classification if monitoring}
        #{native_config(hosts.size + portals.size + 1) if native}
        #{authority_map(quic)}
        map "$host|$gate_authority" $forward_host {
          "~*^(?<gate_name>[^|]+)\\|\\k<gate_name>(?<gate_port>:[0-9]+)$" "$host$gate_port";
          default $host;
        }
        # Advertise the external port even with Docker port mappings.
        map $forward_host $gate_h3_port {
          "~:(?<gate_external_port>[0-9]{1,5})$" $gate_external_port;
          default 443;
        }
        map $scheme $gate_alt_svc {
          https 'h3=":$gate_h3_port"; ma=3600';
          default "";
        }
        map $request $gate_block { default ""; }
        map $gate_block $gate_close {
          default 0;
          #{RequestBlock::POLICY.map { |name| "#{name} 1;" }.join(' ') if RequestBlock.status(settings) == '444'}
        }
        # Locations with their own auth_request_set do not inherit these bindings.
        auth_request_set $gate_visitor $upstream_http_x_gate_visitor;
        auth_request_set $gate_auth_status $upstream_status;
        auth_request_set $gate_block $upstream_http_x_gate_block;
        map $gate_visitor $gate_client_ip {
          "" $realip_remote_addr;
          default $gate_visitor;
        }
        map $scheme $x_forwarded_scheme { default $scheme; }
        map $scheme $x_forwarded_proto { default $scheme; }
        map $request $gate_log_scope { default default; }
        map $request $gate_acme_route { default ""; }
        map $request $gate_proxy_suffix { default ""; }
        # App-only cookies pass straight through. Only mixed cookies need
        # session selection and removal of private cookies in the check.
        map $http_cookie $gate_check_cookie {
          default "";
          ~*(?:__Host-(?:csrf|s_)|nrg_) $http_cookie;
        }
        map $gate_check_cookie $gate_clean_cookie {
          "" $http_cookie;
          default $upstream_http_x_gate_cookie;
        }
        map $request $acl_action { default ruby; }
        map $acl_action $acl_reason {
          default $upstream_http_x_gate_block;
          global_block global_block;
          deny_list deny_list;
          default_deny default_deny;
        }
        #{acl&.maps}
        #{console_maps.join("\n")}
        #{access_logging(settings, events_dir).rstrip.gsub("\n", "\n    ")}
        ssl_protocols TLSv1.2 TLSv1.3;
        #{'ssl_session_cache shared:ysnp_tls:2m;' if settings.fetch('tls_session_cache', false) && !RuntimeDirectory.without_comments(advanced_http).match?(/\bssl_session_cache\b/)}
        #{'quic_gso on;' if quic && settings.fetch('quic_gso', false) && !RuntimeDirectory.without_comments(advanced_http).match?(/\bquic_gso\b/)}
        # Lazy maps inspect Connection only for a WebSocket candidate.
        map "$request_method:$server_protocol:$http_connection" $gate_ws_candidate {
          default "";
          "~*^GET:HTTP/1[.]1:(?:[^,]*,)*[ \\x09]*upgrade[ \\x09]*(?:,|$)" websocket;
        }
        map $http_upgrade $gate_ws_upgrade { default ""; websocket $gate_ws_candidate; }
        map $gate_ws_upgrade $gate_ws_connection { default ""; websocket upgrade; }
        map $http_upgrade $connection_upgrade { default upgrade; '' close; }
        map $http_upgrade $pool_connection_upgrade { default upgrade; '' ""; }
        #{pools}
        map $uri $asset_age { default off; ~*\\.(css|js|gif|png|jpg|jpeg|webp|svg|ico|woff2?)$ 30m; }
        upstream gate { server #{listener('NRG_PUMA_PORT', "#{Store.data}/run/management.sock")}; }
        server {
          listen #{listener('NRG_STATUS_PORT', "#{runtime}/status.sock")};
          access_log off;
          location = /stub_status { stub_status; }
          #{'location = /native_http_status { api /status/; }' if native}
          location = /health {
            proxy_pass_request_headers off;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_set_header X-Gate-Scope health;
            proxy_read_timeout 3s;
            proxy_pass http://gate/health;
          }
          location / { return 200 "#{version}"; }
        }
        server {
          #{listen(http_port, 'default_server')}
          #{native_zone('default_http', native)}
          #{privacy(unassigned: true, custom_html: global_error_html)}
          #{challenge}
          #{default_site(settings)}
        }
        server {
          #{listen(https_port, 'ssl default_server')}
          #{native_zone('default_http', native)}
          #{listen(https_port, 'quic reuseport default_server') if quic}
          #{privacy(unassigned: true, custom_html: global_error_html)}
          #{"error_log stderr warn;\n#{RuntimeDirectory::TLS_FILTERED_LOG.join(' ')};" if monitoring}
          #{"#{RuntimeDirectory::TLS_SNI_LOG.join(' ')};" if monitoring && LogFiles.persist?(settings, 'persist_tls_rejected')}
          ssl_reject_handshake on;
          #{default_site(settings)}
        }
        #{advanced_http}
        #{management(settings)}
        #{metrics_server}
        #{servers.join("\n")}
      }
    ANGIE
    # Custom server/location directives must not re-enable a log with no reader.
    unless monitoring || RuntimeDirectory.managed_logs?(config, events_dir, runtime, monitoring: false)
      raise ConfigError, 'Remove custom log directives and external includes before disabling monitoring.'
    end
    config
  end

  def validate(file, binary: 'angie')
    RuntimeDirectory.prepare_angie(Store.data)
    cmd = AngieIsolation.command(Store.data, binary)
    log, result = Open3.capture2e(*cmd, '-e', 'stderr', '-t', '-p', "#{directory}/", '-c', file, unsetenv_others: true)
    raise ConfigError, log.lines.first(5).join unless result.success? && !log.include?('conflicting server name')
  end

  def status_address
    return Addrinfo.tcp('127.0.0.1', port(ENV['NRG_STATUS_PORT'])) if ENV['NRG_STATUS_PORT']
    Addrinfo.unix("#{runtime}/status.sock")
  end

  def serving?(version)
    status_address.connect(timeout: 0.25) do |io|
      io.write("GET / HTTP/1.0\r\n\r\n")
      return false unless io.wait_readable(0.25)
      io.read_nonblock(4096, exception: false).to_s.end_with?(version)
    end
  rescue SystemCallError, SocketError, IOError
    false
  end

  def apply(bootstrap: false, reuse: false)
    unless Store.db.in_transaction?
      return Store.db.transaction(mode: :immediate) { apply(bootstrap: bootstrap, reuse: reuse) }
    end
    MUTEX.synchronize do
      dir = directory
      FileUtils.mkdir_p("#{dir}/empty")
      # Changes can originate in the certificate worker and management process.
      File.open("#{dir}/apply.lock", File::RDWR | File::CREAT, 0o600) do |lock|
        lock.flock(File::LOCK_EX)
        install(dir, bootstrap, reuse).tap do
          Store.db.after_commit { Logbook.refresh_servers }
          Logbook.event('ruby_management', bootstrap ? 'Angie configuration prepared' : 'Angie configuration applied')
        end
      end
    end
  rescue Sequel::DatabaseError => e
    raise e.wrapped_exception if e.wrapped_exception.is_a?(ConfigError)
    raise
  rescue SystemCallError => e
    raise ConfigError, e.message
  end

  def install(dir, bootstrap, reuse)
    version = SecureRandom.hex(12)
    temp = "#{dir}/candidate-#{version}.conf"
    file = "#{dir}/nginx.conf"
    previous = File.read(file) if File.file?(file)
    begin
      if bootstrap
        # A SIGKILL can leave unbound Unix socket paths in the persistent volume.
        [*Dir.glob("#{runtime}/tls-*.sock"), "#{runtime}/status.sock"].each do |socket|
          File.unlink(socket) if File.socket?(socket)
        end
      end
      settings = Store.settings
      if settings['default_site'] == 'html'
        File.write(temp, settings.fetch('default_html', ''), perm: 0o600)
        File.rename(temp, "#{dir}/#{default_page(settings)}")
      end
      hosts = Store.all('hosts').select { |item| item.fetch('enabled', true) }
      pages = [error_html(settings), *hosts.reject { |item| item['type'] == 'management' }.map { |item| error_html(item, global: settings) }]
      pages.compact.uniq.each do |html|
        destination = "#{dir}/#{error_filename(html)}"
        next if File.file?(destination) && File.read(destination) == html
        File.write(temp, html, perm: 0o600)
        File.rename(temp, destination)
      end
      hosts.each do |item|
        next unless item['type'] == 'proxy'
        validate_availability!(item)
        ca = upstream_ca(item)
        unless ca.empty?
          destination = "#{dir}/#{upstream_ca_filename(ca)}"
          unless File.file?(destination) && File.read(destination) == ca
            File.write(temp, ca, perm: 0o600)
            File.rename(temp, destination)
          end
        end
        mode = item['maintenance_enabled'] ? 'maintenance' : 'offline'
        next if availability_action(item, mode) == 'neutral' || availability_html(item, mode).empty?
        File.write(temp, availability_html(item, mode), perm: 0o600)
        File.rename(temp, "#{dir}/#{availability_page(item, mode)}")
      end
      candidate = preview(version: version)
      if reuse && previous
        old_version = previous[/location \/ \{ return 200 "([0-9a-f]{24})"; \}/, 1]
        if old_version && candidate.gsub(version, old_version) == previous && serving?(old_version)
          Store.publish_acl("#{dir}/acl-#{old_version}") if previous.include?("/acl-#{old_version}")
          return true
        end
      end
      File.write(temp, candidate, perm: 0o600)
      validate(temp)
      File.rename(temp, file)
      Store.publish_acl("#{dir}/acl-#{version}") if candidate.include?("/acl-#{version}")
      return true if bootstrap
      begin
        pid = Integer(File.read("#{runtime}/nginx.pid").strip, 10)
        raise ConfigError, 'Invalid Angie PID' unless pid.positive?
        Process.kill('HUP', pid)
        50.times do
          return true if serving?(version)
          sleep 0.1
        end
        raise ConfigError, 'Angie did not activate candidate configuration'
      rescue StandardError
        if previous
          File.write(temp, previous, perm: 0o600)
          File.rename(temp, file)
          Process.kill('HUP', pid) if pid&.positive?
        end
        raise
      end
    ensure
      FileUtils.rm_f(temp)
    end
  end
  private :install
end
