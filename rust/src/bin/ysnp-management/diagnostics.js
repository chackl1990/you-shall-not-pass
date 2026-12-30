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
  const cert = document.querySelector('#f-certificate_id');
  const automatic = cert?.querySelector('option[value="auto"]');
  if (automatic) {
    const domains = document.getElementById('domains-source') || document.getElementById('f-domains');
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
      hint.textContent = auto ? originalHint : 'Manual selection. Choose Automatic to match the domains again.';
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
        hint.textContent = match ? 'Selected automatically for all domains. Matching wildcard certificates take priority.'
          : id ? 'The certificate list changed. The match will be checked on save.'
          : 'No matching certificate. Automatic will use the default self-signed certificate.';
      } catch {
        if (revision !== current) return;
        last = null;
        hint.textContent = 'Automatic selection will be checked on save.';
      }
    };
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
      if (auto) event.formData.set(cert.name, 'auto');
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
        fields[key].addEventListener('input', () => { if (!manual) version.value = '1.1'; });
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
          if (!manual) version.value = best;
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
          if (!cert.pem) continue;
          if (existing.includes(normalize(cert.pem))) {
            add(card, 'div', 'Already in private CA bundle');
            continue;
          }
          const label = add(card, 'label', '', 'form-check mt-1 mb-0');
          const box = add(label, 'input', '', 'form-check-input');
          box.type = 'checkbox';
          box.addEventListener('input', event => event.stopPropagation());
          add(label, 'span', 'Select '+cert.role, 'form-check-label');
          choices.push({box, cert});
        }
        if (!chain.some(cert => cert.role === 'Root CA')) {
          add(result, 'div', 'No root CA available. Obtain the root from the operator if required. An intermediate alone may not establish trust.');
        }
        if (!choices.length) return;
        add(result, 'div', 'Verify each SHA-256 fingerprint independently before adding a CA. A private bundle replaces system trust for this host and all its locations.', 'mt-2');
        const apply = add(result, 'button', 'Add selected CAs', 'btn btn-outline-primary mt-2');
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
            add(result, 'div', 'Maximum 16 CA certificates and 64 KiB. Review your existing bundle.');
            apply.disabled = true;
            return;
          }
          const ok = await askAction('Have you verified the SHA-256 fingerprints of all '+selected.length+' selected CAs through a trusted channel? A malicious CA can impersonate your backend. This edits the unsaved form only.', 'Add selected CAs', true);
          if (!ok || current !== revision || bundle.value !== before) return;
          bundle.value = next;
          bundle.dispatchEvent(new Event('input', {bubbles:true}));
          result.className = 'alert mt-2 text-break alert-info';
          result.textContent = 'CA bundle updated in this form. Enable verification and test again before saving.';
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
  const badges = document.querySelectorAll('[data-status-id]');
  if (badges.length) {
    const active = () => Array.from(badges).some(cell =>
      /^(pending|Queued|Validating|Waiting for DNS Timeout|revoking)$/.test(cell.textContent.trim()));
    async function refresh() {
      if (!active()) return;
      if (!document.hidden) {
        try {
          const resp = await fetch('/certificates/status', {cache:'no-store',redirect:'error'});
          if (resp.status === 403) return;
          if (resp.ok) {
            const statuses = await resp.json();
            for (const cell of badges) {
              const value = statuses[cell.dataset.statusId];
              if (typeof value === 'string') cell.textContent = value;
            }
          }
        } catch { /* Leave the last successful result visible. */ }
      }
      if (active()) setTimeout(refresh, 5000);
    }
    if (active()) setTimeout(refresh, 5000);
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
