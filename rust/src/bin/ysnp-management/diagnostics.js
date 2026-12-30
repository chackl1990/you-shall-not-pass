// Manual diagnostics. Use only a fixed list of fields from the editor.
// In particular, do not send passwords, TOTP keys or the sealed form.
(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  const field = name => byId('f-' + name)?.value.trim() || '';
  const csrf = document.querySelector('input[name="_csrf"]')?.value;
  const line = (box, text, tag = 'div') => {
    const child = document.createElement(tag);
    child.textContent = text;
    box.append(child);
    return child;
  };
  function bind(button, box, url, fields, render) {
    const el = byId(button);
    if (!el || !csrf) return;
    el.addEventListener('click', async () => {
      const out = byId(box);
      el.disabled = true;
      out.textContent = 'Checking…';
      try {
        const body = new URLSearchParams({_csrf: csrf, ...fields()});
        const reply = await fetch(url, {method: 'POST', body, redirect: 'error', cache: 'no-store'});
        if (!reply.ok) throw new Error();
        const data = await reply.json();
        out.replaceChildren();
        render(data, out);
      } catch {
        out.textContent = 'Check failed. Verify the input and try again.';
      } finally {
        el.disabled = false;
      }
    });
  }
  const countrySource = byId('f-geoip_source');
  if (countrySource) {
    const output = byId('country-test-result');
    const countryUrl = byId('f-geoip_url');
    let revision = 0, checking;
    const reset = () => { revision++; output.replaceChildren(); };
    countrySource.addEventListener('change', reset);
    countryUrl.addEventListener('input', reset);
    bind('test-country', 'country-test-result', '/settings/test-country', () => {
      checking = revision;
      return {source: countrySource.value, url: countrySource.value === 'mmdb' ? countryUrl.value.trim() : ''};
    }, (data, out) => {
      if (checking !== revision) return;
      const result = line(out, data.message);
      result.className = data.ok ? 'text-success' : 'text-danger';
    });
  }
  bind('suggest-certificate', 'match-result', '/hosts/certificate',
    () => ({domains:byId('domains-source')?.value || field('domains')}), (info, out) => {
      const select = byId('f-certificate_id');
      const option = Array.from(select.options).find(o => o.value === String(info.id));
      if (!option) { out.textContent = 'No matching certificate found.'; return; }
      out.textContent = 'Suggested certificate · ' + option.textContent;
      const button = line(out, 'Use certificate', 'button');
      button.type = 'button';
      button.className = 'btn btn-sm ms-2';
      button.addEventListener('click', () => {
        select.value = option.value;
        select.dispatchEvent(new Event('change', {bubbles:true}));
        out.replaceChildren();
      });
    });
  const browserCert = byId('f-auth_certificate_id');
  const cert = browserCert || byId('f-certificate_id');
  const automatic = cert?.querySelector('option[value="auto"]');
  if (automatic) {
    const domains = browserCert ? byId('f-auth_domain') : byId('domains-source') || byId('f-domains');
    const hint = document.getElementById('certificate-hint');
    const originalHint = hint.textContent;
    let auto = cert.value === 'auto', last, revision = 0;
    const reset = () => {
      revision++;
      last = null;
      if (auto) {
        cert.value = 'auto';
        cert.dispatchEvent(new Event('input'));
      }
      hint.textContent = auto ? originalHint : 'Manual selection. Choose Automatic to match the hostname again.';
    };
    const preview = async () => {
      if (!auto) return;
      const names = domains.value.trim().split(/[\s,]+/).filter(Boolean);
      const key = JSON.stringify(names);
      if (!names.length || key === last) return;
      last = key;
      const current = ++revision;
      hint.textContent = 'Checking certificates…';
      const body = new URLSearchParams({_csrf: cert.form.elements._csrf.value});
      body.append('domains', names.join('\n'));
      try {
        const response = await fetch('/hosts/certificate', {method:'POST', body, redirect:'error', cache:'no-store'});
        if (!response.ok) throw new Error();
        const {id} = await response.json();
        if (revision !== current) return;
        const match = id && [...cert.options].find(option => option.value === String(id));
        cert.value = match ? match.value : 'auto';
        cert.dispatchEvent(new Event('input'));
        hint.textContent = match ? (browserCert ? 'Selected automatically for browser sign-in only.'
          : 'Selected automatically for all domains. Matching wildcard certificates take priority.')
          : id ? 'The certificate list changed. The match will be checked on save.'
          : 'No matching certificate. Automatic will use the default self-signed certificate.';
      } catch {
        if (revision !== current) return;
        last = null;
        hint.textContent = 'Automatic selection will be checked on save.';
      }
    };
    if (!auto && browserCert) reset();
    domains.addEventListener('input', reset);
    domains.addEventListener('change', preview);
    document.addEventListener('shown.bs.tab', () => { if (cert.offsetWidth) preview(); });
    cert.addEventListener('change', () => {
      auto = cert.value === 'auto';
      reset();
      if (auto) preview();
    });
    // Revalidate the automatic choice against the submitted names and current certificates.
    cert.form.addEventListener('formdata', event => {
      if (auto && (!browserCert || field('login') !== 'none')) event.formData.set(cert.name, 'auto');
      if (browserCert && auto && field('login') === 'none') event.formData.delete(cert.name);
    });
  }
  const hostType = document.getElementById('f-type');
  if (hostType?.querySelector('option[value="proxy"]')) {
    const fields = hostType.form.elements;
    const scheme = document.getElementById('f-scheme');
    const version = document.getElementById('f-upstream_http_version');

    const probe = document.getElementById('test-upstream');
    if (probe) {
      const result = document.getElementById('probe-result');
      const risk = document.getElementById('upstream-risk');
      const accept = document.getElementById('f-upstream_insecure');
      const verify = hostType.form.querySelector('input[type=checkbox][name=upstream_verify]');
      let revision = 0;
      const wsPath = document.getElementById('probe-ws-path');
      let manual = Boolean(hostType.form.querySelector('input[name=id]'));
      version.addEventListener('change', () => { manual = true; });
      for (const key of ['target','port','scheme','upstream_host','upstream_tls_name','upstream_ca_pem']) {
        fields[key].addEventListener('input', () => {
          if (!manual) {
            version.value = version.disabled ? '1.1' : '3';
            version.dispatchEvent(new Event('selection-updated'));
          }
        });
      }
      function showProtocols(protocols) {
        const panel = document.createElement('div');
        panel.className = 'mb-2';
        const names = {'1.1':'HTTP/1.1', '2':'HTTP/2', '3':'HTTP/3', ws:'WebSockets'};
        for (const key of ['1.1','2','3','ws']) {
          const info = protocols[key];
          const line = document.createElement('div');
          line.className = 'd-flex justify-content-between gap-2 py-1 border-bottom';
          line.dataset.protocol = key;
          const name = document.createElement('strong');
          name.textContent = names[key];
          const state = document.createElement('span');
          const detail = info.status ? 'HTTP '+info.status : (info.reason || 'no response').replaceAll('_',' ');
          state.textContent = info.reason === 'requires_https' ? 'Requires HTTPS' :
            (info.confirmed ? 'Confirmed' : 'Not confirmed')+' · '+detail;
          state.className = info.confirmed ? 'text-success' : 'text-secondary';
          line.append(name, state);
          panel.append(line);
        }
        const best = ['3','2','1.1'].find(key => protocols[key].confirmed && (key === '1.1' || !version.disabled));
        const advice = document.createElement('div');
        advice.className = 'mt-2 fw-semibold';
        if (best) {
          if (!manual) {
            version.value = best;
            version.dispatchEvent(new Event('selection-updated'));
          }
          advice.textContent = (manual ? 'Recommended: ' : 'Selected: ')+names[best]+(manual ? '. Your setting is unchanged.' : '.');
        } else {
          advice.textContent = 'No eligible HTTP version confirmed. Check the destination and TLS settings.';
        }
        panel.append(advice);
        if (Object.values(protocols).some(info => info.confirmed && info.status >= 400)) {
          const note = document.createElement('div');
          note.textContent = 'Protocol confirmed, but the application rejected a request. HTTP/2 and HTTP/3 use HEAD.';
          panel.append(note);
        }
        if (!protocols.ws.confirmed) {
          const note = document.createElement('div');
          note.textContent = 'WebSockets may need a different path, authentication or an Origin header. The upgrade switch stays unchanged.';
          panel.append(note);
        }
        result.prepend(panel);
      }
      function showChain(chain, current) {
        const bundle = fields.upstream_ca_pem;
        const before = bundle.value;
        const normalize = value => value.replace(/\s/g, '');
        const existing = normalize(before);
        const choices = [];
        const add = (parent, tag, text, classes = '') => {
          const el = document.createElement(tag);
          el.className = classes;
          el.textContent = text;
          parent.append(el);
          return el;
        };
        add(result, 'h4', 'Certificate chain', 'mt-3 mb-1');
        for (const [index, cert] of chain.entries()) {
          const card = add(result, 'div', '', 'border-top py-2');
          add(card, 'strong', (index + 1)+'. '+cert.role+' · '+cert.source);
          add(card, 'div', 'Subject: '+(cert.subject || cert.names || '—'));
          if (cert.names && cert.subject) add(card, 'div', 'Names: '+cert.names);
          add(card, 'div', 'Issuer: '+cert.issuer);
          add(card, 'div', 'Valid: '+new Date(cert.from).toLocaleString()+' – '+new Date(cert.until).toLocaleString());
          add(card, 'div', 'SHA-256: '+cert.fingerprint, 'font-monospace small');
          if (index === 0) {
            add(card, 'div', cert.self_signed
              ? 'Self-signed. This certificate can be trusted directly for the expected name.'
              : 'Issued by a CA. Also add the trusted CA chain. This server certificate alone cannot establish trust.',
              'mt-1 fw-semibold');
            if (cert.is_ca) add(card, 'div', 'This certificate is also a CA and can issue other certificates.');
          }
          if (!cert.pem) continue;
          if (existing.includes(normalize(cert.pem))) {
            add(card, 'div', 'Already in private trust bundle');
            continue;
          }
          const label = add(card, 'label', '', 'form-check mt-1 mb-0');
          const box = add(label, 'input', '', 'form-check-input');
          box.type = 'checkbox';
          box.addEventListener('input', event => event.stopPropagation());
          add(label, 'span', 'Select '+cert.role, 'form-check-label');
          choices.push({box, cert});
        }
        if (!chain[0]?.self_signed && !chain.some(cert => cert.role === 'Root CA')) {
          add(result, 'div', 'No root CA available. Obtain the root from the operator if required. An intermediate alone may not establish trust.');
        }
        if (!choices.length) return;
        add(result, 'div', 'Verify each SHA-256 fingerprint independently before adding a certificate. A private bundle replaces system trust for this host and all its locations.', 'mt-2');
        const apply = add(result, 'button', 'Add selected certificates', 'btn btn-outline-primary mt-2');
        apply.type = 'button';
        apply.disabled = true;
        for (const {box} of choices) box.addEventListener('change', () => {
          apply.disabled = !choices.some(choice => choice.box.checked);
        });
        apply.addEventListener('click', async () => {
          const selected = choices.filter(choice => choice.box.checked).map(choice => choice.cert);
          if (!selected.length || current !== revision) return;
          const next = [before.trim(), ...selected.map(cert => cert.pem.trim())].filter(Boolean).join('\n')+'\n';
          if (next.length > 65536 || (next.match(/-----BEGIN CERTIFICATE-----/g) || []).length > 16) {
            add(result, 'div', 'Maximum 16 certificates and 64 KiB. Review your existing bundle.');
            apply.disabled = true;
            return;
          }
          const ok = await askAction('Have you verified the SHA-256 fingerprints of all '+selected.length+' selected certificates through a trusted channel? An untrusted certificate can impersonate your backend. This edits the unsaved form only.', 'Add selected certificates', true);
          if (!ok || current !== revision || bundle.value !== before) return;
          bundle.value = next;
          bundle.dispatchEvent(new Event('input', {bubbles:true}));
          result.className = 'alert mt-2 text-break alert-info';
          result.textContent = 'Trust bundle updated in this form. Enable verification and test again before saving.';
          result.hidden = false;
          bundle.focus();
        });
      }
      function updateProbe() {
        revision++;
        result.hidden = true;
        const proxy = hostType.value === 'proxy';
        probe.closest('details').hidden = !proxy;

        risk.hidden = !proxy || scheme.value !== 'https' || verify.checked;
        accept.required = !risk.hidden;
        if (risk.hidden) accept.checked = false;
      }
      hostType.form.addEventListener('input', updateProbe);
      hostType.addEventListener('change', updateProbe);
      scheme.addEventListener('change', updateProbe);
      updateProbe();
      probe.addEventListener('click', async () => {
        if (accept.required && !accept.reportValidity()) return;
        const body = new URLSearchParams({_csrf:fields._csrf.value,domain:document.getElementById('f-domains').value.trim().split(/[\s,]+/)[0],allow_invalid:accept.checked?'1':'0'});
        for (const key of ['target','port','scheme','upstream_host','upstream_tls_name','upstream_ca_pem']) body.set(key,fields[key].value.trim());
        body.set('websocket_path',wsPath.value.trim());
        const current = revision;
        probe.disabled = true;
        result.className = 'alert mt-2 text-break alert-info';
        result.hidden = false;
        result.textContent = 'Checking HTTP versions and WebSocket upgrade…';
        try {
          const response = await fetch('/hosts/test-upstream',{method:'POST',body,redirect:'error',cache:'no-store'});
          if (!response.ok) throw new Error();
          const data = await response.json();
          if (current !== revision) return;
          const warnings = [...new Set([...(data.issues || []),data.reason].filter(Boolean))];
          const lines = [data.status && 'HTTP '+data.status, data.host && 'Host: '+data.host,
            ...warnings.map(w => w.replaceAll('_',' ')),
            data.reason === 'upstream_empty_response' && 'Empty body. Check virtual host routing or try the destination name or IP in Upstream Host override.'];
          result.classList.replace('alert-info', warnings.length || data.status >= 400 ? 'alert-warning':'alert-success');
          result.replaceChildren(...lines.filter(Boolean).map(line => {
            const row = document.createElement('div'); row.textContent = line; return row;
          }));
          if (data.protocols) showProtocols(data.protocols);
          if (data.chain?.length) showChain(data.chain, current);
        } catch { if (revision !== current) return; result.textContent = 'Test failed. Check your session and try again.'; }
        finally { probe.disabled = false; }
      });
    }
  }
  for (const elem of document.querySelectorAll('.certificate-table time[data-time]')) {
    const date = new Date(Number(elem.dataset.time) * 1000);
    if (isNaN(date)) continue;
    const clock = document.createElement('span');
    clock.className = 'text-secondary small';
    clock.textContent = date.toLocaleTimeString();
    elem.replaceChildren(date.toLocaleDateString() + ' ', clock);
  }
  for (const button of document.querySelectorAll('[data-open-dialog]')) {
    const dialog = document.getElementById(button.dataset.openDialog);
    const form = dialog.querySelector('form');
    dialog.querySelector('[data-certificate-name]').textContent = button.closest('[data-label]').dataset.label;
    // A row's search text and click target must exclude the hidden form.
    document.body.append(dialog);
    button.addEventListener('click', () => dialog.showModal());
    dialog.querySelector('[data-cancel]').addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => {
      form.reset();
      for (const input of dialog.querySelectorAll('[data-secret]')) input.value = '';
    });
  }
  const events = byId('certificate-events');
  if (events) {
    const log = events.closest('details');
    const latest = () => {
      if (log.open) requestAnimationFrame(() => { events.scrollTop = events.scrollHeight; });
    };
    log.addEventListener('toggle', latest);
    latest();
  }
  const badges = [...document.querySelectorAll('[data-status-id]')];
  const failures = byId('certificate-failures');
  if (badges.length && failures) {
    function showFailures() {
      const fragment = document.createDocumentFragment();
      for (const cell of badges) {
        const {statusId, validation, failure, retry} = cell.dataset;
        if (!validation || !failure) continue;
        const alert = document.createElement('div');
        alert.className = 'alert alert-danger d-block mb-2';
        const title = line(alert, cell.closest('[data-label]').dataset.label, 'a');
        title.href = '/certificates/' + statusId;
        title.className = 'alert-link';
        line(alert, ' · ' + validation, 'span');
        line(alert, failure);
        if (Number(retry) > 0) {
          const time = new Date(Number(retry) * 1000);
          line(alert, 'Next attempt · ' + time.toLocaleString(), 'small');
        }
        fragment.append(alert);
      }
      failures.replaceChildren(fragment);
    }
    function schedule() {
      let delay = Infinity;
      for (const cell of badges) {
        if (/^(pending|queued|validating|waiting for dns timeout|revoking)$/.test(cell.dataset.state)) {
          delay = 5000;
          break;
        }
        const retry = Number(cell.dataset.retry) * 1000;
        if (retry > 0) delay = Math.min(delay, Math.max(retry - Date.now(), 5000));
      }
      if (Number.isFinite(delay)) setTimeout(refresh, Math.min(delay, 300000));
    }
    async function refresh() {
      if (!document.hidden) {
        try {
          const resp = await fetch('/certificates/status', {cache:'no-store',redirect:'error'});
          if (resp.status === 403) return;
          if (resp.ok) {
            const statuses = await resp.json();
            let changed = false;
            for (const cell of badges) {
              const id = cell.dataset.statusId;
              const value = statuses[id];
              if (typeof value !== 'string') continue;
              const detail = statuses.diagnostics?.[id];
              const message = detail?.message || '';
              const retry = String(detail?.retry || 0);
              if (value !== cell.textContent || message !== cell.dataset.failure || retry !== cell.dataset.retry) {
                cell.textContent = value;
                cell.dataset.state = value.toLowerCase();
                cell.dataset.failure = message;
                cell.dataset.retry = retry;
                changed = true;
              }
            }
            if (changed) showFailures();
          }
        } catch { /* Leave the last successful result visible. */ }
      }
      schedule();
    }
    showFailures();
    schedule();
  }
})();

// Refresh the update controls when a job or certificate reservation changes.
// Preserve a work-in-progress form and never resubmit a previous POST.
(() => {
  const box = document.getElementById('update-status');
  if (!box || box.dataset.busy !== 'true') return;
  let edited = false;
  document.addEventListener('input', () => { edited = true; }, {once:true});
  async function check() {
    if (edited) return;
    if (!document.hidden) {
      try {
        const response = await fetch('/updates/status', {cache:'no-store',redirect:'error'});
        if (response.status === 403) return;
        if (response.ok) {
          const state = await response.json();
          if (!state.busy && !state.certificate_busy && !state.restarting && !edited) {
            location.replace('/updates');
            return;
          }
        }
      } catch { /* The selected service may still be restarting. */ }
    }
    setTimeout(check, 5000);
  }
  setTimeout(check, 5000);
})();

// Tests are optional. A public lookup requires consent for the exact domain.
(() => {
  function attachNotice(notice) {
    if (!notice || notice.dataset.armed) return;
    notice.dataset.armed = '1';
    const button = notice.querySelector('button.btn-close');
    const deadline = Date.now() + Number(notice.dataset.remaining) * 1000;
    let timer;
    const expire = () => {
      clearTimeout(timer);
      if (!notice.isConnected || Date.now() >= deadline) {
        window.removeEventListener('pageshow', expire);
        document.removeEventListener('visibilitychange', expire);
        notice.remove();
      } else {
        timer = setTimeout(expire, deadline - Date.now() + 10);
      }
    };
    expire();
    window.addEventListener('pageshow', expire);
    document.addEventListener('visibilitychange', expire);
    button.addEventListener('click', async () => {
      button.disabled = true;
      const body = new URLSearchParams({_csrf: document.querySelector('input[name=_csrf]').value,
        notice_id: notice.dataset.httpNotice});
      try {
        const response = await fetch('/certificates/http-test/dismiss',
          {method:'POST', body, redirect:'error', cache:'no-store'});
        if (!response.ok || !(await response.json()).ok) throw new Error();
        notice.remove();
        expire();
      } catch {
        button.disabled = false;
        if (!notice.querySelector('[role=alert]')) {
          const message = document.createElement('div');
          message.setAttribute('role','alert');
          message.textContent = 'Could not dismiss this result. Check your session and try again.';
          notice.append(message);
        }
      }
    });
  }
  attachNotice(document.querySelector('[data-http-notice]'));
  const alerts = document.querySelector('#overview-alerts');
  if (alerts) new MutationObserver(() => attachNotice(alerts.querySelector('[data-http-notice]')))
    .observe(alerts,{childList:true});

  for (const controls of document.querySelectorAll('[data-http-controls]')) {
    const form = controls.closest('#new-cert');
    const root = form || controls.closest('#http-test');
    const field = root.querySelector(form ? '#certificate-domains' : '#http-domain');
    const choice = root.querySelector('#test-domain');
    const consent = controls.querySelector('[data-consent]');
    const external = controls.querySelector('[data-test-mode=external]');
    const local = controls.querySelector('[data-test-mode=local]');
    const status = controls.querySelector('[role=status]');
    const results = new Map();
    const table = root.querySelector('#http-domain-results');
    const labels = {passed:'Passed', failed:'Failed', warning:'Warning', untested:'Not tested'};
    const colors = {passed:'green', failed:'red', warning:'orange', untested:'secondary'};
    function outcome(domain) {
      const values = Object.values(results.get(domain) || {});
      return ['failed', 'warning', 'passed'].find(state => values.includes(state)) || 'untested';
    }
    function renderResults() {
      if (!table) return;
      const domains = names();
      table.hidden = !domains.length;
      const rows = domains.slice(0, 100).map(domain => {
        const row = document.createElement('tr');
        const name = document.createElement('td');
        name.className = 'text-break';
        name.textContent = domain;
        row.append(name);
        const modes = results.get(domain) || {};
        for (const state of [outcome(domain), modes.local || 'untested', modes.external || 'untested']) {
          const cell = document.createElement('td');
          const badge = document.createElement('span');
          badge.className = 'badge bg-' + colors[state] + '-lt';
          badge.textContent = labels[state];
          cell.append(badge);
          row.append(cell);
        }
        return row;
      });
      table.querySelector('tbody').replaceChildren(...rows);
    }
    function record(domain, mode, state) {
      const modes = results.get(domain) || {};
      modes[mode] = state;
      results.set(domain, modes);
      renderResults();
    }
    const names = () => [...new Set((form ? field.value.split(/[\s,]+/) : [field.value])
      .map(name => name.trim().toLowerCase().replace(/\.$/, '')).filter(Boolean))];
    function reset() {
      consent.checked = false;
      external.disabled = true;
      status.replaceChildren();
    }
    function update() {
      reset();
      if (!choice) return;
      const domains = names();
      const selected = choice.value;
      for (const domain of results.keys()) {
        if (!domains.includes(domain)) results.delete(domain);
      }
      choice.replaceChildren(...domains.slice(0, 100).map(domain => new Option(domain, domain)));
      if (domains.includes(selected)) choice.value = selected;
      renderResults();
      root.querySelector('#test-domain-choice').hidden = domains.length < 2;
    }
    field.addEventListener('input', update);
    choice?.addEventListener('change', reset);
    consent.addEventListener('change', () => { external.disabled = !consent.checked; });
    update();
    controls.addEventListener('click', async event => {
      const mode = event.target.dataset.testMode;
      if (!mode || local.disabled || (mode === 'external' && !consent.checked)) return;
      const domain = choice ? choice.value : names()[0];
      if (!domain || domain.includes('*') || names().length > 100) {
        status.textContent = 'Enter a domain name. Wildcards require DNS-01.';
        return;
      }
      const body = new URLSearchParams({domain, mode, _csrf:root.querySelector('[name=_csrf]').value});
      if (mode === 'external') body.set('consent', '1');
      body.set('inline', '1');
      reset();
      const locked = [local, consent, ...(form ? [choice, form.querySelector('[type=submit]'),
        form.elements.type, form.elements.dns_provider] : [])];
      locked.forEach(el => { el.disabled = true; });
      field.readOnly = true;
      status.textContent = mode === 'external' ? 'Waiting for Let’s Debug… Up to 40 seconds.' : 'Checking local routing…';
      try {
        const response = await fetch('/certificates/http-test', {method:'POST', body, redirect:'error'});
        if (!response.ok) throw new Error();
        const report = await response.json();
        if (report.domain !== domain || !['passed', 'failed', 'warning'].includes(report.outcome)) throw new Error();
        record(domain, mode, report.outcome);
        if (!form) root.querySelector('#http-test-result')?.remove();
        const notice = document.createElement('div');
        notice.textContent = [domain, report.message, ...(report.findings || [])].join(' · ');
        status.replaceChildren(notice);
        if (typeof report.url === 'string' && report.url.startsWith('https://letsdebug.net/')) {
          const link = document.createElement('a');
          link.href = report.url;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          link.textContent = 'Open public report';
          notice.append(' ', link);
        }
        if (report.notice_id && report.remaining > 0) {
          const close = document.createElement('button');
          close.type = 'button';
          close.className = 'btn-close';
          close.title = 'Dismiss HTTP-01 result';
          close.setAttribute('aria-label',close.title);
          notice.className = 'alert alert-info alert-dismissible d-block mb-0';
          notice.dataset.httpNotice = report.notice_id;
          notice.dataset.remaining = report.remaining;
          notice.prepend(close);
          attachNotice(notice);
        }
      } catch {
        record(domain, mode, 'failed');
        status.textContent = 'Test could not start or finish. Check the hostname and try again.';
      } finally {
        field.readOnly = false;
        locked.forEach(el => { el.disabled = false; });
      }
    });
    form?.addEventListener('submit', event => {
      if (form.elements.type.value !== 'acme' || form.elements.dns_provider.value) return;
      const warnings = ['failed', 'warning', 'untested'].flatMap(state => {
        const domains = names().filter(name => outcome(name) === state);
        if (!domains.length) return [];
        const label = {failed:'Failed HTTP-01 test', warning:'HTTP-01 warnings', untested:'No HTTP-01 test'}[state];
        return [label + ': ' + domains.slice(0, 3).join(', ') +
          (domains.length > 3 ? ' and ' + (domains.length - 3) + ' more' : '')];
      });
      if (local.disabled || (warnings.length && !confirm(warnings.join('\n') + '\n\nContinue anyway?'))) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    }, true);
  }
  document.querySelector('#acme-enabled')?.addEventListener('change', event => {
    event.target.form.requestSubmit();
  });
})();
