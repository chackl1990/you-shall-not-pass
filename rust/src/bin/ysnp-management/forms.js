// Progressive controls keep the serialized settings and imported metadata.
(() => {
  'use strict';
  const form = document.querySelector('form.resource-editor');
  if (!form) return;
  const kind = form.dataset.kind;
  const field = key => form.querySelector('#f-' + key);
  const visible = (keys, show) => {
    for (const key of keys.split(' ')) {
      const row = form.querySelector('[data-field="' + key + '"]');
      if (row) row.hidden = !show;
    }
  };
  const entry = key => field(key)?.value;
  const checked = key => field(key)?.checked;
  const update = () => {
    if (kind === 'hosts') {
      const type = entry('type') || form.dataset.type;
      const proxy = type === 'proxy';
      const consoleHost = type === 'management';
      visible('scheme port target upstream_http_version proxy_redirect proxy_buffering proxy_request_buffering upstream_keepalive cache websockets tuning forward_auth maintenance_enabled offline_action', proxy);
      visible('redirect_code redirect_url preserve_path', type === 'redirect');
      visible('acme_passthrough force_ssl error_page_mode persist_access_log access_log_url', !consoleHost);
      visible('acme_port', checked('acme_passthrough') && !consoleHost);
      visible('upstream_host', proxy);
      const tls = entry('scheme') === 'https';
      visible('upstream_verify upstream_tls_name upstream_ca_pem', proxy && tls);
      visible('upstream_insecure', proxy && tls && !checked('upstream_verify'));
      for (const prefix of ['maintenance', 'offline']) {
        const mode = entry(prefix + '_action');
        const active = proxy && (prefix === 'offline' || checked('maintenance_enabled'));
        visible(prefix + '_action', active);
        visible(prefix + '_html', active && mode === 'html');
        for (const key of ['target', 'scheme', 'port']) visible(prefix + '_' + key, active && mode === 'target');
      }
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
      visible('user_list_ids', ['basic', 'gui', 'gui_totp'].includes(login));
      visible('otp_bypass_ids', ['gui', 'gui_totp', 'totp'].includes(login));
      visible('new_key', login === 'totp');
      visible('access_log_paths', entry('access_log_url') === 'allowlist');
      const warning = form.querySelector('#or-warning');
      if (warning) warning.hidden = entry('logic') !== 'or' || entry('default_rule') !== 'allow' || login === 'none';
    }
    if (kind === 'lists') {
      const type = entry('type');
      visible('entries', type === 'country' || type === 'addresses');
      visible('list_ids', type === 'combined');
      visible('url format interval', type === 'feed');
      visible('column', type === 'feed' && entry('format') !== 'plain');
    }
  };
  form.addEventListener('change', event => {
    if (kind === 'hosts') {
      if (event.target === field('http2') && !checked('http2')) field('http3').checked = false;
      if (event.target === field('http3') && checked('http3')) field('http2').checked = true;
      if (event.target === field('scheme') && entry('scheme') === 'http') field('upstream_http_version').value = '1.1';
      if (event.target === field('upstream_verify') && checked('upstream_verify')) field('upstream_insecure').checked = false;
    }
    update();
  });
  form.addEventListener('invalid', event => {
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
  const definitions = [
    ['proxy_connect_timeout', 'Connect timeout', '10s'],
    ['proxy_read_timeout', 'Upstream read timeout', checked('websockets') ? '3600s' : '120s'],
    ['proxy_send_timeout', 'Upstream send timeout', '120s'],
    ['send_timeout', 'Client send timeout', '120s'],
    ['client_body_buffer_size', 'Request body buffer', '128k'],
    ['client_max_body_size', 'Maximum request size', '100m']
  ];
  const box = document.createElement('div');
  box.className = 'row g-2';
  for (const [key, title, example] of definitions) {
    const row = document.createElement('div');
    row.className = 'col-md-6 col-xl-4 proxy-tuning';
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
    input.pattern = key.endsWith('timeout') ? '[0-9]{1,9}(ms|s|m|h|d)?'
      : key === 'client_max_body_size' ? '[0-9]{1,9}[kKmMgG]?' : '[0-9]{1,9}[kKmM]?';
    const controls = () => {
      input.readOnly = !enabled.checked;
      input.required = enabled.checked;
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
    box.append(row);
    if (key === 'client_body_buffer_size') {
      for (const [preset, caption] of [['streaming', 'Stream uploads'], ['upload', 'Buffer uploads'], ['default', 'Standard buffer']]) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-sm me-1 mt-1';
        button.dataset.uploadPreset = preset;
        button.textContent = caption;
        button.addEventListener('click', () => {
          enabled.checked = true;
          field('proxy_request_buffering').checked = preset !== 'streaming';
          input.value = preset === 'upload' ? '256k' : '128k';
          sync();
        });
        row.append(button);
      }
    }
  }
  raw.hidden = true;
  raw.after(box);
})();
// Load before auth.js. The confirmation lives inside the encrypted envelope.
// The writer always checks authorization, revision and sensitivity again.
(() => {
  'use strict';
  window.askAction ??= async message => window.confirm(message);
  const target = ['action', 'id', 'revision', 'snapshot', 'report', 'plan', 'certificate', 'slug', 'sha', 'version', 'reason', 'tag', 'source'];
  for (const form of document.querySelectorAll('form[data-sealed]')) {
    const intent = document.createElement('input');
    intent.type = 'hidden';
    intent.name = 'intent';
    intent.dataset.secret = '';
    intent.disabled = true;
    form.append(intent);
    const routine = form.querySelector('[data-routine]');
    let send = false;
    let pending = false;
    if (routine) {
      routine.hidden = true;
      for (const field of routine.querySelectorAll('[data-secret]')) field.required = false;
    }
    const original = routine && new FormData(form);
    form.addEventListener('formdata', event => {
      const data = event.formData;
      // Location radio names group the visual control. Only the JSON is stored.
      for (const field of form.querySelectorAll('input[data-policy][name]')) data.delete(field.name);
      if (!original) return;
      for (const key of new Set(data.keys())) {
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
      intent.value = JSON.stringify(target.map(key => data.get(key) || ''));
      if (!routine || !routine.hidden || send) {
        send = false;
        return;
      }
      event.preventDefault();
      event.stopImmediatePropagation();
      pending = true;
      data.delete('_form');
      data.delete('_sealed');
      data.set('resource_path', '/' + form.dataset.kind + '/' + data.get('id'));
      let required = true;
      try {
        const response = await fetch('/resource-confirmation', {method: 'POST', credentials: 'same-origin',
          body: new URLSearchParams(data), cache: 'no-store', redirect: 'error'});
        if (response.ok) required = (await response.json()).required !== false;
      } catch { /* Leave confirmation enabled. */ }
      pending = false;
      if (required) {
        routine.hidden = false;
        for (const field of routine.querySelectorAll('[data-secret]')) field.required = true;
        routine.querySelector('input')?.focus();
      } else {
        send = true;
        form.requestSubmit();
      }
    });
  }
})();
