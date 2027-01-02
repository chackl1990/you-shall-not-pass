// Progressive controls keep the serialized settings and imported metadata.
(() => {
  'use strict';
  const form = document.querySelector('form.resource-editor');
  if (!form) return;
  const kind = form.dataset.kind;
  document.getElementById('vl-check')?.addEventListener('click', () =>
    document.getElementById('vl-test').requestSubmit());
  // Enhance the server's expanded sections only when the tab controls
  // are available. Keep each field in the same form throughout.
  const sections = [...form.querySelectorAll(':scope > details[data-panel]')];
  let pagesTab;
  let activate = () => {};
  if (sections.length > 1) {
    const nav = document.createElement('div');
    nav.className = 'nav nav-tabs px-2 pt-2';
    nav.setAttribute('role', 'tablist');
    nav.setAttribute('aria-label', 'Configuration sections');
    const content = document.createElement('div');
    content.className = 'tab-content';
    sections[0].before(nav, content);
    let loginTab;
    for (const [index, section] of sections.entries()) {
      const tab = document.createElement('button');
      const panel = document.createElement('section');
      panel.className = 'tab-pane card-body' + (index ? '' : ' active show');
      panel.id = 'editor-panel-' + index;
      panel.setAttribute('role', 'tabpanel');
      tab.type = 'button';
      tab.textContent = section.querySelector('summary').textContent;
      tab.className = 'nav-link' + (index ? '' : ' active');
      tab.id = 'editor-tab-' + index;
      tab.dataset.bsToggle = 'tab';
      tab.dataset.bsTarget = '#' + panel.id;
      tab.setAttribute('role', 'tab');
      tab.setAttribute('aria-controls', panel.id);
      tab.setAttribute('aria-selected', String(index === 0));
      panel.setAttribute('aria-labelledby', tab.id);
      nav.append(tab);
      if (section.dataset.panel === 'Pages') pagesTab = tab;
      if (section.dataset.panel === 'Login') loginTab = tab;
      if (section.dataset.panel === 'VictoriaLogs' && location.hash === '#victoria')
        requestAnimationFrame(() => tab.click());
      panel.append(section.querySelector(':scope > div'));
      content.append(panel);
      section.remove();
    }
    const protection = document.getElementById('panel-protection');
    if (protection && loginTab) {
      // The rule forms are siblings of the editor and keep their own CSRF,
      // confirmation and submission. Only their visibility follows Login.
      loginTab.setAttribute('aria-controls', loginTab.getAttribute('aria-controls') + ' ' + protection.id);
      const login = form.querySelector('#f-login');
      const syncProtection = () => {
        protection.hidden = !loginTab.classList.contains('active') || login.value === 'none';
      };
      login.addEventListener('change', syncProtection);
      nav.addEventListener('shown.bs.tab', syncProtection);
      syncProtection();
      if (location.hash === '#panel-protection') {
        loginTab.click();
        requestAnimationFrame(() => !protection.hidden && protection.scrollIntoView({block: 'nearest'}));
      }
    }
    activate = element => {
      const panel = element.closest('.tab-pane');
      if (panel && !panel.classList.contains('active'))
        document.getElementById(panel.getAttribute('aria-labelledby'))?.click();
    };
  }
  const field = key => form.querySelector('#f-' + key);
  const visible = (keys, show) => {
    for (const key of keys.split(' ')) {
      for (const row of form.querySelectorAll(`[data-field="${key}"], [data-heading-for="${key}"]`))
        row.hidden = !show;
    }
  };
  const entry = key => field(key)?.tagName === 'FIELDSET'
    ? field(key).querySelector('input:checked')?.value : field(key)?.value;
  const checked = key => field(key)?.checked;
  const newHost = kind === 'hosts' && !form.querySelector('input[name=id]');
  let httpsLimit = '3';
  let priorForce, hstsSelected = false;
  const hasDirectives = text => String(text ?? '').split(/\r?\n/).some(line => !/^\s*(#|$)/.test(line));
  // These conditions mirror the worker's keepalive validation. Never change
  // a destination, protocol or credential policy just to enable pooling.
  const reuseConnections = (proxy, routes) => {
    const toggle = field('upstream_keepalive');
    const hint = document.getElementById('keepalive-hint');
    if (!toggle || !hint) return;
    let reason = '';
    if (entry('scheme') !== 'http' || entry('upstream_http_version') !== '1.1')
      reason = 'Unavailable for HTTPS, HTTP/2 or HTTP/3 upstreams. This option applies only to plain HTTP/1.1.';
    else if (!routes || routes.some(route => route.scheme !== 'http'))
      reason = 'Every custom location must also use plain HTTP.';
    else if (checked('proxy_redirect'))
      reason = 'Unavailable while Proxy redirects is enabled.';
    else if (checked('forward_auth') || routes.some(route => route.access?.forward_auth))
      reason = 'Unavailable while this host or a custom location passes Authorization to the upstream.';
    else if (form.dataset.customHttp === 'true')
      reason = 'Unavailable with custom global HTTP directives in Settings.';
    else if (hasDirectives(entry('advanced')) || routes.some(route => hasDirectives(route.advanced)))
      reason = 'Unavailable with custom Angie directives on this host or a location.';
    const blocked = !proxy || Boolean(reason);
    if (blocked !== toggle.disabled) {
      if (blocked) {
        toggle.dataset.preference = String(toggle.checked);
        toggle.checked = false;
      } else {
        toggle.checked = toggle.dataset.preference === 'true';
      }
      toggle.disabled = blocked;
    }
    toggle.setAttribute('aria-describedby', hint.id);
    hint.textContent = reason || 'Plain HTTP/1.1 destinations only. Client HTTPS is supported.';
  };
  const protocols = (proxy, consoleHost) => {
    const force = field('force_ssl');
    if (consoleHost) {
      priorForce ??= force?.checked;
      if (force) force.checked = true;
    } else if (force && priorForce !== undefined) {
      force.checked = priorForce;
      priorForce = undefined;
    }
    const addDomain = form.querySelector('[data-add-domain]');
    if (addDomain) addDomain.hidden = consoleHost;
    const custom = document.getElementById('custom-locations');
    if (custom) custom.hidden = !proxy;
    const filtering = form.querySelector('input[name=filter_ids]:not([value=""])');
    visible('filter_ids filter_code', !consoleHost || Boolean(filtering));
    const hint = id => document.getElementById(id);
    const locations = entry('locations') || '[]';
    const conflict = hint('console-conflict');
    if (conflict) {
      const blocked = consoleHost && (Boolean(filtering) ||
        field('manager_ids')?.selectedOptions.length > 0 ||
        Boolean(entry('advanced')?.trim()) || !/^\s*\[\s*\]\s*$/.test(locations));
      conflict.hidden = !blocked;
      const save = form.querySelector('button[type=submit]');
      if (save) save.disabled = blocked;
      hint('console-description').hidden = !consoleHost;
      const explanation = hint('console-login');
      const login = field('login');
      if (explanation) explanation.hidden = !consoleHost;
      const option = login?.querySelector('option[value="none"]');
      const label = consoleHost ? 'Management account only' : 'No authentication';
      if (option && option.textContent !== label) {
        option.textContent = label;
        login.dispatchEvent(new Event('selection-updated'));
      }
    }
    let routes = [];
    let locationsTLS = form.dataset.locationTls === 'true';
    let basic = form.dataset.locationBasic === 'true';
    if (field('locations')) {
      try {
        routes = JSON.parse(locations);
        locationsTLS = routes.every(route => route.scheme === 'https');
        basic = routes.some(route => route.access?.login === 'basic');
      } catch { reuseConnections(proxy, null); return; }
    }
    const secure = consoleHost || force?.checked || (proxy && basic) ||
      !['', 'none', undefined].includes(entry('login')) || (field('certificate_id') ? Number(entry('certificate_id')) > 0 : form.dataset.certificate === 'true');
    if (newHost && !hstsSelected && field('hsts')) {
      const httpsOnly = consoleHost || force?.checked || (proxy && basic) || !['', 'none', undefined].includes(entry('login'));
      field('hsts').checked = Boolean(httpsOnly && entry('certificate_id'));
    }
    for (const toggle of [field('http2'), field('http3')]) {
      if (!toggle || toggle.disabled === !secure) continue;
      if (secure) toggle.checked = toggle.dataset.preference !== 'false';
      else {
        toggle.dataset.preference = String(toggle.checked);
        toggle.checked = false;
      }
      toggle.disabled = !secure;
    }
    if (secure && checked('http3')) field('http2').checked = true;
    const version = field('upstream_http_version');
    const wasDisabled = version.disabled;
    version.disabled = !proxy || !secure || entry('scheme') !== 'https' || !locationsTLS;
    if (proxy && version.disabled) version.value = '1.1';
    else if (newHost && wasDisabled && !version.disabled) version.value = httpsLimit;
    if (wasDisabled !== version.disabled) version.dispatchEvent(new Event('selection-updated'));
    reuseConnections(proxy, routes);
    const acme = field('acme_port');
    if (acme) {
      acme.required = proxy && checked('acme_passthrough');
      acme.disabled = !acme.required;
      acme.min = 1;
      acme.max = 65535;
      const same = acme.value && acme.value === entry('port');
      const routing = hint('acme-routing');
      routing.textContent = 'HTTP-01 only → HTTP port ' + (acme.value || '—') + ' without the destination folder. ' +
        'Application → ' + entry('scheme').toUpperCase() + ' port ' + (entry('port') || '—') + '.' +
        (same ? ' Both ports match. Change the application port under General → Forward port if needed.' : '');
      routing.classList.toggle('text-warning', Boolean(same));
    }
    const consoleHint = hint('console-port-hint');
    if (consoleHint) consoleHint.hidden = !proxy || entry('scheme') !== 'https' || entry('port') !== '81';
  };
  const update = () => {
    if (kind === 'hosts') {
      const type = entry('type') || form.dataset.type;
      const proxy = type === 'proxy';
      const consoleHost = type === 'management';
      const login = entry('login') !== 'none';
      if (!login && field('forward_auth')) field('forward_auth').checked = false;
      visible('forward_auth', login && proxy);
      visible('scheme port target upstream_http_version proxy_redirect proxy_buffering proxy_request_buffering upstream_keepalive cache websockets tuning maintenance_enabled offline_action', proxy);
      visible('redirect_code redirect_url preserve_path', type === 'redirect');
      visible('acme_passthrough', proxy);
      visible('force_ssl error_page_mode persist_access_log access_log_url', !consoleHost);
      if (pagesTab) pagesTab.hidden = consoleHost;
      protocols(proxy, consoleHost);
      visible('acme_port', proxy && checked('acme_passthrough'));
      visible('upstream_host', proxy);
      const tls = entry('scheme') === 'https';
      visible('upstream_verify upstream_tls_name upstream_ca_pem', proxy && tls);
      visible('upstream_insecure', proxy && tls && !checked('upstream_verify'));
      for (const prefix of ['maintenance', 'offline']) {
        const mode = entry(prefix + '_action');
        const active = proxy;
        visible(prefix + '_action', active);
        visible(prefix + '_html', active && ['html', 'target'].includes(mode));
        for (const key of ['target', 'scheme', 'port']) visible(prefix + '_' + key, active && mode === 'target');
      }
    }
    if (kind === 'streams' && field('stream_tls')) {
      const tls = field('stream_tls');
      tls.disabled = !checked('tcp');
      if (tls.disabled) tls.checked = false;
      const tcpCert = field('certificate_id');
      visible('certificate_id', tls.checked);
      tcpCert.disabled = !tls.checked;
      tcpCert.required = tls.checked;
    }
    if (kind === 'settings') {
      visible('geoip_url', entry('geoip_source') === 'mmdb');
      visible('default_redirect_url', entry('default_site') === 'redirect');
      visible('default_html', entry('default_site') === 'html');
      visible('worker_count', entry('worker_mode') === 'custom');
    }
    if (kind === 'hosts' || kind === 'settings')
      visible('error_html', entry('error_page_mode') === 'html' && entry('type') !== 'management');
    if (kind === 'hosts' || kind === 'streams') {
      const login = entry('login');
      const authenticated = login !== 'none';
      const portal = kind === 'streams' && authenticated;
      visible('bypass_ids logic remove_keys', authenticated);
      for (const input of form.querySelectorAll('[name=remove_keys]')) input.disabled = !authenticated;
      if (field('new_key')) field('new_key').disabled = login !== 'totp';
      if (kind === 'streams') {
        visible('auth_domain auth_certificate_id http3 connection_mode timeout access_log_url', portal);
      }
      visible('user_list_ids', ['basic', 'gui', 'gui_totp'].includes(login));
      visible('otp_bypass_ids', ['gui', 'gui_totp', 'totp'].includes(login));
      visible('new_key', login === 'totp');
      visible('access_log_paths', entry('access_log_url') === 'allowlist' && (portal || kind === 'hosts' && (entry('type') || form.dataset.type) !== 'management'));
      const warning = form.querySelector('#or-warning');
      if (warning) warning.hidden = entry('logic') !== 'or' || entry('default_rule') !== 'allow';
    }
    if (kind === 'lists') {
      const type = entry('type');
      visible('entries', type === 'country' || type === 'addresses');
      visible('list_ids', type === 'combined');
      visible('url format interval', type === 'feed');
      visible('column', type === 'feed' && entry('format') !== 'plain');
    }
  };
  if (kind === 'hosts') {
    for (const key of ['locations', 'certificate_id', 'port', 'acme_port', 'advanced', 'manager_ids']) {
      const el = field(key);
      el?.addEventListener('input', update);
      if (key === 'locations') el?.addEventListener('change', update);
    }
  }
  form.addEventListener('change', event => {
    if (kind === 'hosts') {
      if (event.target === field('hsts')) hstsSelected = true;
      if (event.target === field('http2') && !checked('http2')) field('http3').checked = false;
      if (event.target === field('http3') && checked('http3')) field('http2').checked = true;
      if (newHost && event.target === field('upstream_http_version')) httpsLimit = event.target.value;
      if (event.target === field('upstream_verify') && checked('upstream_verify')) field('upstream_insecure').checked = false;
    }
    update();
  });
  form.addEventListener('invalid', event => {
    activate(event.target);
    for (let node = event.target.parentElement; node && node !== form; node = node.parentElement) {
      if (node.tagName === 'DETAILS') node.open = true;
      if (node.hasAttribute('data-field')) node.hidden = false;
    }
  }, true);
  update();

  const raw = field('tuning');
  if (!raw) return;
  let options;
  try { options = JSON.parse(raw.value || '{}'); } catch { return; }
  if (!options || Array.isArray(options) || typeof options !== 'object') return;
  // Preserve the implicit read timeout on hosts that predate proxy settings.
  if (!raw.value.trim()) {
    options.proxy_read_timeout = {enabled: true, value: checked('websockets') ? '3600s' : '60s'};
  }
  const request = field('proxy_request_buffering');
  if (request) {
    const key = 'client_body_buffer_size';
    const standard = '128k';
    const controls = document.createElement('div');
    controls.className = 'upload-buffer d-flex flex-wrap gap-2 align-items-center mt-2';
    const label = document.createElement('label');
    label.className = 'form-label mb-0';
    label.textContent = 'Request body buffer';
    const size = document.createElement('input');
    size.type = 'text';
    size.id = 'f-' + key;
    size.className = 'form-control';
    size.pattern = '[0-9]{1,9}[kKmM]?';
    label.htmlFor = size.id;
    request.setAttribute('aria-controls', size.id);
    controls.append(label, size);
    const save = () => {
      // Only numeric sizes belong in the Angie settings. Off is a display value.
      options[key] = {enabled: request.checked, value: request.checked ? size.value : standard};
      raw.value = JSON.stringify(options);
    };
    for (const [preset, caption, value] of [
      ['streaming', 'Streaming', null],
      ['default', 'Standard · 128 KiB', standard],
      ['upload', 'Upload · 256 KiB', '256k']
    ]) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'btn btn-sm';
      button.dataset.uploadPreset = preset;
      button.textContent = caption;
      button.addEventListener('click', () => {
        if (value === null) {
          request.click();
        } else {
          size.value = value;
          save();
        }
      });
      controls.append(button);
    }
    const show = value => {
      size.disabled = !request.checked;
      size.required = request.checked;
      size.value = request.checked ? value : 'Off';
      controls.querySelectorAll('button').forEach(button => { button.disabled = !request.checked; });
    };
    request.addEventListener('change', () => { show(standard); save(); });
    size.addEventListener('input', save);
    show(options[key]?.enabled ? options[key].value : standard);
    request.closest('label').after(controls);
  }
  // Angie treats a bare number as seconds. Disabling an override restores
  // the HTTP defaults in ysnp.conf, even on a WebSocket host.
  const millis = text => {
    const match = /^([0-9]{1,9})(ms|s|m|h|d)?$/.exec(text);
    return match ? Number(match[1]) * ({ms:1, s:1000, m:60000, h:3600000, d:86400000})[match[2] || 's'] : NaN;
  };
  const definitions = [
    ['proxy_connect_timeout', 'Connect timeout', '5s'],
    ['proxy_read_timeout', 'Upstream read timeout', '60s'],
    ['proxy_send_timeout', 'Upstream send timeout', '30s'],
    ['send_timeout', 'Client send timeout', '30s'],
    ['client_max_body_size', 'Maximum request size', '100m']
  ];
  const box = document.createElement('div');
  box.className = 'row g-2';
  const units = document.createElement('div');
  units.className = 'col-12 form-hint';
  units.id = 'timeout-units';
  units.textContent = 'Timeouts accept ms, s, m, h or d. A number alone means seconds.';
  box.append(units);
  for (const [key, title, example] of definitions) {
    const row = document.createElement('div');
    row.className = 'col-md-6 col-xl-4 proxy-tuning';
    row.dataset.tuning = key;
    const label = document.createElement('label');
    label.className = 'form-check form-switch';
    const enabled = document.createElement('input');
    enabled.type = 'checkbox';
    enabled.className = 'form-check-input';
    enabled.checked = options[key]?.enabled === true;
    label.append(enabled, document.createTextNode(title));
    const input = document.createElement('input');
    input.type = 'text';
    input.id = 'f-' + key;
    input.setAttribute('aria-label', title);
    input.value = options[key]?.value ?? example;
    input.placeholder = example;
    input.className = 'form-control';
    input.pattern = key.endsWith('timeout') ? '[0-9]{1,9}(ms|s|m|h|d)?' : '[0-9]{1,9}[kKmMgG]?';
    const original = enabled.checked ? input.value : example;
    const hint = document.createElement('div');
    hint.className = 'form-hint';
    hint.id = input.id + '-hint';
    const warning = document.createElement('div');
    warning.className = 'text-warning small';
    warning.dataset.timeoutWarning = key;
    warning.id = input.id + '-warning';
    warning.hidden = true;
    if (key.endsWith('timeout')) input.setAttribute('aria-describedby', units.id + ' ' + hint.id + ' ' + warning.id);
    const controls = () => {
      input.readOnly = !enabled.checked;
      input.required = enabled.checked;
      if (!key.endsWith('timeout')) return;
      const next = enabled.checked ? input.value : example;
      const duration = millis(next);
      input.dataset.duration = next;
      input.setCustomValidity(duration === 0 && next !== original ? 'Enter a positive duration or turn off the override.' : '');
      hint.hidden = enabled.checked;
      hint.textContent = 'Built-in default ' + example + '. The saved override is inactive.';
      const shorter = duration > 0 && duration < millis(original);
      warning.hidden = !shorter;
      warning.textContent = shorter ? title + ' reduced from ' + original + ' to ' + next + '. ' +
        (key === 'proxy_read_timeout' ? 'Slow response headers or gaps between reads can cause a 504 or interrupt a WebSocket.'
          : 'Slow connections may time out earlier.') : '';
    };
    const sync = () => {
      controls();
      options[key] = {enabled: enabled.checked, value: input.value || example};
      raw.value = JSON.stringify(options);
    };
    enabled.addEventListener('change', sync);
    input.addEventListener('input', sync);
    controls();
    row.append(label, input);
    if (key.endsWith('timeout')) row.append(hint, warning);
    box.append(row);
  }
  raw.hidden = true;
  raw.after(box);
})();
// Load before auth.js. The confirmation lives inside the encrypted envelope.
// The writer always checks authorization, revision and sensitivity again.
(() => {
  'use strict';
  window.askAction ??= async message => window.confirm(message);
  // The dialog has no network action and its password fields have no
  // names. Only auth.js can submit the requested credentials, sealed.
  const approval = document.getElementById('editor-approval');
  const askCredentials = async (container, label, submitter) => {
    const dialog = approval.content.firstElementChild.cloneNode(true);
    const password = dialog.querySelector('#credential-password');
    const code = dialog.querySelector('#credential-code');
    const input = container.querySelector('[data-key=admin_password]');
    const second = container.querySelector('[data-key=admin_code]');
    if (!input) return false;
    code.disabled = !second;
    code.closest('label').hidden = !second;
    dialog.querySelector('h2').textContent = label;
    const note = dialog.querySelector('#credential-note');
    const target = container.closest('[data-label]')?.dataset.label;
    const form = container.closest('form');
    const warnings = Array.from(form.querySelectorAll('[data-timeout-warning]:not([hidden])'),
      node => node.closest('[data-field]').hidden ? '' : node.textContent).filter(Boolean);
    const forward = form.querySelector('#f-forward_auth');
    if (forward?.defaultChecked && !forward.checked && form.elements.login.value === 'none')
      warnings.push('No authentication turns off Authorization forwarding. Applications that require Basic or Bearer headers may return 401.');
    if (form.id === 'monitoring-settings') {
      const enabled = form.elements.monitoring_enabled;
      const key = form.elements.require_key;
      if (enabled.defaultChecked && !enabled.checked) {
        warnings.push('Turning off monitoring stops all access logs, dashboard metrics and Prometheus. Requests during this time cannot be recovered.');
      }
      if (key?.defaultChecked && !key.checked) {
        warnings.push('Without an API key, every allowed source can read metrics, host names and certificate names.');
      }
      const lists = form.elements.metrics_allow_ids;
      if (!lists.selectedOptions.length && Array.from(lists.options).some(option => option.defaultSelected)) {
        warnings.push('Removing all source lists allows any source IP that passes global rules.');
      }
    }
    note.textContent = [target, form.dataset.confirmNote, ...warnings].filter(Boolean).join(' ');
    note.hidden = !note.textContent;
    const accept = dialog.querySelector('[value=accept]');
    if (warnings.length || submitter?.matches('.btn-danger, .btn-outline-danger, .action-danger')) accept.className = 'btn btn-danger';
    const finished = new Promise(resolve => dialog.addEventListener('close', resolve, {once:true}));
    dialog.querySelector('[value=cancel]').addEventListener('click', () => dialog.close('cancel'));
    document.body.append(dialog);
    dialog.showModal();
    password.focus();
    await finished;
    const ok = dialog.returnValue === 'accept' && password.value && (!second || code.value);
    if (ok) {
      input.value = password.value;
      if (second) second.value = code.value;
    }
    password.value = code.value = '';
    dialog.remove();
    return Boolean(ok);
  };
  for (const button of document.querySelectorAll('button[data-ask]')) {
    button.addEventListener('click', async event => {
      event.preventDefault();
      if (await askAction(button.dataset.ask, button.textContent, button.classList.contains('btn-outline-danger')))
        button.form.requestSubmit(button);
    });
  }
  const target = ['action', 'id', 'revision', 'snapshot', 'report', 'plan', 'certificate', 'slug', 'sha', 'version', 'reason', 'tag', 'source', 'scope'];
  for (const form of document.querySelectorAll('form[data-sealed]')) {
    const intent = document.createElement('input');
    intent.type = 'hidden';
    intent.name = 'intent';
    intent.dataset.secret = '';
    intent.disabled = true;
    form.append(intent);
    const routine = form.querySelector('[data-routine]');
    const credentials = approval && form.querySelector('[data-confirmation]');
    let send = false;
    let pending = false;
    if (routine) routine.hidden = true;
    if (credentials) {
      credentials.hidden = true;
      for (const field of credentials.querySelectorAll('[data-secret]')) field.required = false;
    }
    const original = routine && new FormData(form);
    // Initial UI synchronization may already have cleared a saved switch.
    if (original && form.querySelector('#f-forward_auth')?.defaultChecked && !original.getAll('forward_auth').includes('1'))
      original.append('forward_auth', '1');
    form.addEventListener('formdata', event => {
      const data = event.formData;
      // Location radio names group the visual control. Only the JSON is stored.
      for (const field of form.querySelectorAll('input[data-policy][name]')) data.delete(field.name);
      if (!original) return;
      // Older records may omit proxy_redirect. On an explicit opt-in send
      // the visible off switch even if it matches the editor's initial value.
      const enablingReuse = data.getAll('upstream_keepalive').includes('1') &&
        !original.getAll('upstream_keepalive').includes('1');
      // A missing switch and an unchecked switch look identical on older hosts.
      // Keep both halves of the TLS decision when the scheme changes.
      const switchingToTLS = form.dataset.kind === 'hosts' && data.get('scheme') === 'https' &&
        original.get('scheme') !== 'https';
      for (const key of new Set(data.keys())) {
        if (switchingToTLS && (key === 'upstream_verify' || key === 'upstream_insecure')) continue;
        if (enablingReuse && key === 'proxy_redirect') continue;
        if (key.startsWith('_') || ['id', 'action', 'revision'].includes(key)) continue;
        // A form opened on a legacy row can display defaults for absent keys.
        // Leave unchanged values on the server exactly as they were.
        if (JSON.stringify(original.getAll(key)) === JSON.stringify(data.getAll(key))) data.delete(key);
      }
    });
    form.addEventListener('submit', async event => {
      if (event.defaultPrevented || pending || intent.hasAttribute('name')) {
        event.preventDefault();
        event.stopImmediatePropagation();
        return;
      }
      const data = new FormData(form);
      const keys = form.getAttribute('action') === '/backups' ? [...target, 'interval', 'keep', 'ack'] : target;
      intent.value = JSON.stringify(keys.map(key => data.get(key) || ''));
      if (!credentials || send) {
        send = false;
        return;
      }
      event.preventDefault();
      event.stopImmediatePropagation();
      pending = true;
      let required = true;
      if (routine) {
        data.delete('_form');
        data.delete('_sealed');
        data.set('resource_path', '/' + form.dataset.kind + '/' + data.get('id'));
        try {
          const response = await fetch('/resource-confirmation', {method: 'POST', credentials: 'same-origin',
            body: new URLSearchParams(data), cache: 'no-store', redirect: 'error'});
          if (response.ok) required = (await response.json()).required !== false;
        } catch { /* Leave confirmation enabled. */ }
      }
      try {
        const label = event.submitter?.getAttribute('aria-label') || event.submitter?.textContent.trim() || 'Confirm changes';
        if (required && !await askCredentials(credentials, label, event.submitter)) return;
        pending = false;
        send = true;
        form.requestSubmit();
      } finally {
        send = pending = false;
        // The encryption handler has already copied the strings by now.
        for (const input of credentials.querySelectorAll('[data-secret]')) input.value = '';
      }
    });
  }
})();

// Poll only while a requested operation is blocking the controls. Return
// with GET even when the status page was the response to a sealed POST.
(() => {
  const panel = document.getElementById('update-status');
  const restarting = document.querySelector('[data-restarting]');
  if (!restarting && panel?.dataset.busy !== 'true') return;
  const destination = location.pathname === '/backups' ? '/backups' : '/updates';
  const dot = document.getElementById('restart-dot');
  let timer, pending = false, done = false;
  const refresh = async () => {
    clearTimeout(timer);
    if (pending || done || document.hidden) return;
    pending = true;
    try {
      const result = await fetch('/updates/status', {cache: 'no-store', redirect: 'manual'});
      if (result.type === 'opaqueredirect' || [401, 403].includes(result.status)) {
        done = true;
      } else if (result.ok) {
        const status = await result.json();
        if (dot) dot.hidden = !status.required.length;
        done = !status.restarting && !status.busy && !status.certificate_busy;
      }
    } catch { /* The listener may be down while the service starts. */ }
    finally {
      pending = false;
      if (done) location.replace(destination);
      else if (!document.hidden) timer = setTimeout(refresh, 5000);
    }
  };
  timer = setTimeout(refresh, restarting ? 5000 : 2500);
  document.addEventListener('visibilitychange', refresh);
})();

(() => {
  const form = document.getElementById('member-delete');
  if (!form) return;
  const submit = form.querySelector('button[type=submit]');
  document.addEventListener('click', event => {
    const button = event.target.closest('button[data-delete-member]');
    if (!button || form.dataset.busy) return;
    form.elements.namedItem('id').value = button.dataset.deleteMember;
    form.elements.namedItem('revision').value = button.dataset.version;
    submit.textContent = 'Delete member “' + button.dataset.label + '”?';
    form.requestSubmit(submit);
  });
})();
