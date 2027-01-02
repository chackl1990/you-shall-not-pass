// Expose the directive where Angie handles the setting. Policy, storage
// and plain TCP/UDP have their own YSNP controls.
(() => {
  'use strict';
  const form = document.querySelector('#host-editor, #stream-editor');
  if (!form) return;
  const stream = form.dataset.kind === 'streams';
  const help = {
    name: 'YSNP service name: Identifies this service in the console and reports.',
    enabled: 'YSNP service state: Publishes or removes the route and its listeners when you apply changes.',
    persist_access_log: 'YSNP access logs: Keeps individual requests for this service according to the logging and VictoriaLogs settings.',
    access_log_url: 'YSNP URL logging: Controls which parts of an HTTP request URL are recorded.',
    access_log_paths: 'YSNP path allowlist: Retains only approved paths when URL logging uses the allowlist.',
    type: 'server: Selects a proxy, redirect, dead host or management console.',
    domains: 'server_name / location: Matches incoming hostnames and optional source path prefixes.',
    scheme: 'proxy_pass: Selects HTTP or HTTPS for the connection to the destination.',
    target: stream ? 'YSNP relay / proxy_pass: Sets the destination address. Angie forwards TCP after TLS termination.'
      : 'proxy_pass: Sets the backend hostname or IP and optional base path.',
    port: stream ? 'YSNP relay / proxy_pass: Sets the destination port for TCP and UDP.'
      : 'proxy_pass: Sets the destination port independently of the public listener.',
    upstream_http_version: 'proxy_http_version: Limits the protocol used with the backend. A lower version may be negotiated.',
    upstream_verify: 'proxy_ssl_verify: Checks the HTTPS backend certificate against trusted issuers and its expected identity.',
    upstream_insecure: 'proxy_ssl_verify off: Accepts an unverified backend certificate. This can expose traffic to interception.',
    upstream_host: 'proxy_set_header Host: Overrides the hostname sent to the backend. Empty uses $host.',
    upstream_tls_name: 'proxy_ssl_name: Sets the name for backend TLS identity checks and SNI.',
    upstream_ca_pem: 'proxy_ssl_trusted_certificate: Selects a custom CA bundle for backend verification instead of system CAs.',
    websockets: 'proxy_set_header Upgrade / Connection: Forwards WebSocket upgrades to the backend.',
    cache: 'expires $asset_age: Allows browsers to cache matching static assets for 30 minutes.',
    block_exploits: 'if / return 403: Rejects selected suspicious query strings and sensitive paths.',
    proxy_redirect: 'proxy_redirect: Allows Angie to rewrite backend Location and Refresh headers.',
    proxy_buffering: 'proxy_buffering: Buffers responses before sending them to the client. Off streams data as it arrives.',
    proxy_request_buffering: 'proxy_request_buffering: Reads the request body before forwarding it. Off allows streaming uploads.',
    client_body_buffer_size: 'client_body_buffer_size: Sizes the request body buffer. Larger uploads can spill to disk.',
    upstream_keepalive: 'upstream / keepalive: Reuses idle connections to compatible HTTP/1.1 backends.',
    acme_passthrough: 'location ^~ /.well-known/acme-challenge/: Forwards eligible HTTP-01 challenges without a local proof to the device, bypassing normal access rules.',
    acme_port: 'proxy_pass: Chooses the HTTP port for device challenges only.',
    forward_auth: 'proxy_set_header Authorization: Forwards the client’s Authorization header to a trusted backend. Off strips it.',
    advanced: 'server: Adds custom Angie directives for this host. Review their effect on generated settings.',
    locations: 'location: Routes requests by longest matching path prefix. A custom root replaces the main backend.',
    redirect_url: 'return: Sends clients to this redirect destination.',
    redirect_code: 'return: Selects the HTTP status for the redirect.',
    preserve_path: 'return / $request_uri: Appends the original request URI to the redirect destination.',
    certificate_id: stream ? 'ssl_certificate / ssl_certificate_key: Identifies the TCP service when Angie terminates TLS.'
      : 'ssl_certificate / ssl_certificate_key: Selects the identity presented to HTTPS clients.',
    force_ssl: 'return 301: Redirects HTTP clients to HTTPS. Authentication can also require HTTPS when this is off.',
    http2: 'http2: Enables HTTP/2 for HTTPS clients.',
    http3: 'http3 / listen quic: Offers HTTP/3 on UDP 443 for ' + (stream ? 'the authorization page.' : 'this HTTPS host.'),
    hsts: 'more_set_headers Strict-Transport-Security: Tells browsers to use HTTPS on future visits.',
    hsts_subdomains: 'Strict-Transport-Security includeSubDomains: Extends HSTS to all subdomains. They must support HTTPS.',
    cloudflare_only: 'YSNP Cloudflare check: Requires a verified Cloudflare peer before trusting the visitor address.',
    default_rule: 'YSNP network policy: Decides access when no network list matches.',
    conflict: 'YSNP network policy: Chooses which result wins when both Allow and Deny lists match.',
    allow_ids: 'YSNP allow lists: Matches client networks for the Allow decision. Global blocks still apply.',
    deny_ids: 'YSNP deny lists: Matches client networks for the Deny decision. The conflict rule resolves overlaps.',
    logic: 'YSNP access policy: AND requires both network access and login. OR accepts either.',
    login: stream ? 'YSNP browser grant: Requires an active authorization page for the client IP when enabled.'
      : 'YSNP application login: Selects the sign-in method. Network rules and management authentication still apply.',
    bypass_ids: 'YSNP login bypass: Skips application credentials for permitted clients on these lists.' + (stream ? ' A browser grant is still required.' : ''),
    user_list_ids: 'YSNP application users: Allows members of the selected lists to sign in.',
    otp_bypass_ids: 'YSNP OTP exemption: Skips only the application OTP check for selected static networks.',
    manager_ids: 'YSNP managers: Grants scoped management rights without granting application access.',
    new_key: 'YSNP TOTP: Creates a named authenticator for TOTP-only sign-in when saved.',
    remove_keys: 'YSNP TOTP: Revokes this authenticator when saved.',
    filter_ids: 'map $uri: Evaluates filter sets in order against the normalized path. The first matching rule wins.',
    filter_code: 'return: Sets the response for Deny. A 444 closes the connection without a response.',
    maintenance_enabled: 'YSNP maintenance route: Replaces the primary backend after access checks.',
    maintenance_action: 'location @ysnp_alternative: Chooses a maintenance response or an alternative backend.',
    maintenance_scheme: 'proxy_pass: Chooses HTTP or HTTPS for the maintenance backend.',
    maintenance_target: 'proxy_pass: Sends eligible GET and HEAD requests here during maintenance.',
    maintenance_port: 'proxy_pass: Sets the maintenance backend port.',
    maintenance_html: 'return 503: Supplies the maintenance page, including fallback when the alternative fails.',
    offline_action: 'error_page 502 504: Chooses a fallback for gateway failures and upstream timeouts.',
    offline_scheme: 'proxy_pass: Chooses HTTP or HTTPS for the offline backend.',
    offline_target: 'proxy_pass: Routes eligible GET and HEAD requests here when the primary backend fails.',
    offline_port: 'proxy_pass: Sets the offline backend port.',
    offline_html: 'return 503: Supplies the offline page when no alternative is available.',
    error_page_mode: 'error_page: Uses global, neutral or custom pages for gateway errors.',
    error_html: 'error_page: Supplies the custom gateway error body for this host.',
    tuning: 'location: Enabled overrides take precedence over inherited defaults. Custom location directives can override these settings.',
    proxy_connect_timeout: 'proxy_connect_timeout: Limits the wait to establish the connection to the backend.',
    proxy_read_timeout: 'proxy_read_timeout: Limits silence between backend reads, including the wait for response headers. Allow for quiet WebSockets.',
    proxy_send_timeout: 'proxy_send_timeout: Limits the gap between writes while sending a request to the backend.',
    send_timeout: 'send_timeout: Limits the gap between writes while sending a response to the client.',
    client_max_body_size: 'client_max_body_size: Rejects larger request bodies with 413 even when buffering is off. Zero removes the size limit.',
    auth_domain: 'server_name: Hosts the HTTPS authorization page for this stream.',
    auth_certificate_id: 'ssl_certificate: Selects the identity of the browser authorization page independently of TCP TLS.',
    stream_tls: 'listen … ssl: Angie terminates incoming TCP TLS on a private socket and forwards plaintext to the destination.',
    incoming_port: 'YSNP relay: Listens on this public port for the selected protocols.',
    tcp: 'YSNP TCP relay: Accepts TCP connections after the stream policy allows them.',
    udp: 'YSNP UDP relay: Forwards permitted datagrams and tracks client associations.',
    timeout: 'YSNP browser grant: Expires access after this many seconds without a browser heartbeat.',
    connection_mode: 'YSNP admission: Restricted mode limits new connections to a 60-second window. Clients sharing an IP share access.',
    connection_limit: 'YSNP stream limit: Caps simultaneous flows for this stream.',
    client_connection_limit: 'YSNP client limit: Caps simultaneous flows per client network on this stream.',
    path: 'location: Matches this path prefix. A trailing slash selects a directory.',
    mode: 'YSNP location policy: Inherits the host policy or applies a separate policy to this path.',
    location_advanced: 'location: Inserts additional Angie directives into this location only.',
    review_import: 'YSNP import review: Confirms review before the imported service can be enabled.',
    rule: 'YSNP sign-in protection: Selects the address or network affected by the rule.',
    action: 'YSNP sign-in protection: Adds a lock or security whitelist entry scoped to this service.',
    probe: 'YSNP WebSocket test: Checks the upgrade handshake on this path without changing routing.',
    tester: 'map $uri: Tests a normalized path against the draft filter order without applying changes.'
  };

  function attach(label, key) {
    if (!label || !help[key] || label.querySelector('.field-info')) return;
    const icon = document.createElement('span');
    icon.className = 'field-info';
    icon.dataset.help = key;
    icon.tabIndex = 0;
    icon.setAttribute('role', 'button');
    icon.setAttribute('aria-label', help[key]);
    label.insertBefore(icon, label.querySelector(':scope > input:not([type=checkbox],[type=hidden]), :scope > select'));
  }
  for (const row of form.querySelectorAll('[data-field]'))
    attach(row.querySelector('legend, .form-label, .form-check-label, h3, label.form-check'), row.dataset.field);
  for (const row of form.querySelectorAll('[data-tuning]')) attach(row.querySelector('label'), row.dataset.tuning);
  attach(form.querySelector('.upload-buffer label'), 'client_body_buffer_size');
  attach(form.querySelector('[name=review_import]')?.closest('label'), 'review_import');
  attach(form.querySelector('#probe-ws-path')?.closest('label'), 'probe');
  attach(document.querySelector('#panel-protection [name=rule]')?.closest('label'), 'rule');
  attach(document.querySelector('#panel-protection [name=type]')?.closest('label'), 'action');
  attach(form.querySelector('#custom-locations h3'), 'locations');
  attach(form.querySelector('label[for=f-locations]'), 'locations');
  const template = form.querySelector('#location-template')?.content;
  if (template) {
    attach(template.querySelector('h4'), 'filter_ids');
    for (const input of template.querySelectorAll('[data-loc], [data-policy]')) {
      const key = input.dataset.loc || input.dataset.policy;
      attach(input.parentElement.querySelector('.form-label, .form-check-label') ||
        input.closest('fieldset')?.querySelector('legend'), key === 'advanced' ? 'location_advanced' : key);
    }
  }

  // One tooltip for the whole dialog, including cloned location controls.
  // Never echo free-form fields, URLs, credentials or certificate material.
  const tip = document.createElement('div');
  tip.className = 'field-tooltip';
  tip.setAttribute('role', 'tooltip');
  tip.hidden = true;
  (form.closest('dialog') || document.body).append(tip);
  let current;
  function hide() {
    current = null;
    tip.hidden = true;
  }
  function show(icon) {
    if (!icon) return;
    current = icon;
    const key = icon.dataset.help;
    const field = form.querySelector('#f-' + key);
    let text = help[key];
    let value;
    if (field?.dataset.duration && field.validity.valid) value = field.dataset.duration;
    if (['proxy_buffering', 'proxy_request_buffering', 'upstream_verify', 'http2', 'http3'].includes(key))
      value = field.checked ? 'on' : 'off';
    if (['filter_code', 'redirect_code'].includes(key)) value = field.value;
    if (key === 'proxy_redirect') value = field.checked ? 'default' : 'off';
    if (key === 'forward_auth') {
      const toggle = icon.closest('.loc-item')?.querySelector('[data-policy=forward_auth]') || field;
      value = toggle.checked ? '$http_authorization' : '""';
    }
    if (['client_max_body_size', 'client_body_buffer_size'].includes(key) &&
        !field.disabled && !field.readOnly && field.validity.valid) value = field.value;
    if (value) text = text.replace(':', () => ' ' + value + ':');
    tip.textContent = text;
    tip.hidden = false;
    const rect = icon.getBoundingClientRect();
    const left = rect.left + rect.width / 2 - tip.offsetWidth / 2;
    const above = rect.top - tip.offsetHeight - 6;
    tip.style.left = Math.max(8, Math.min(left, innerWidth - tip.offsetWidth - 8)) + 'px';
    tip.style.top = (above >= 8 ? above : rect.bottom + 6) + 'px';
  }
  const info = event => event.target.closest('.field-info');
  document.addEventListener('pointerover', event => { if (event.pointerType === 'mouse') show(info(event)); });
  document.addEventListener('pointerout', event => { if (info(event) === current) hide(); });
  document.addEventListener('focusin', event => show(info(event)));
  document.addEventListener('focusout', event => { if (info(event) === current) hide(); });
  document.addEventListener('click', event => {
    const icon = info(event);
    if (!icon) return hide();
    event.preventDefault(); // An info icon must never toggle its enclosing label.
    show(icon);
  });
  document.addEventListener('keydown', event => {
    if (current && event.key === 'Escape') {
      event.preventDefault();
      hide();
    } else if (info(event) && ['Enter', ' '].includes(event.key)) {
      event.preventDefault();
      show(info(event));
    }
  });
  document.addEventListener('scroll', hide, true);
  window.addEventListener('resize', hide);
})();
