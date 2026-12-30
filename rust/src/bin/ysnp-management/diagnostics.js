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
  bind('check-entries', 'entry-result', '/lists/check-entries',
    () => ({entries:field('entries')}), (info, out) => {
      if (info.valid) out.textContent = 'All addresses are valid.';
      else if (Number.isInteger(info.invalid)) {
        const entries = [...new Set(field('entries').split(/[\s,]+/).filter(Boolean))];
        out.textContent = 'Invalid address · ' + (entries[info.invalid] || 'check entries');
      }
    });
  bind('suggest-certificate', 'match-result', '/hosts/certificate',
    () => ({domains:field('domains')}), (info, out) => {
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
  const reason = key => String(key || 'Not confirmed').replace(/^upstream_/, '').replaceAll('_', ' ');
  bind('test-upstream', 'probe-result', '/hosts/test-upstream', () => ({
    target:field('target'), scheme:field('scheme'), port:field('port'),
    domain:field('domains').split(/[\s,]+/)[0], upstream_tls_name:field('upstream_tls_name'),
    upstream_host:field('upstream_host'), upstream_ca_pem:field('upstream_ca_pem'),
    websocket_path:byId('probe-path').value.trim(), allow_invalid:byId('probe-insecure').checked ? '1' : '0'
  }), (info, out) => {
    if (info.host) line(out, 'Host · ' + info.host, 'strong');
    if (info.reason) line(out, reason(info.reason)).className = 'text-danger';
    for (const issue of info.issues || []) {
      if (issue !== info.reason) line(out, reason(issue)).className = 'text-warning';
    }
    for (const version of ['1.1','2','3','ws']) {
      const result = info.protocols?.[version];
      if (!result) continue;
      const name = version === 'ws' ? 'WebSocket' : 'HTTP/' + version;
      line(out, name + (result.status ? ' · ' + result.status : '') + ' · ' +
        (result.confirmed ? 'Confirmed' : reason(result.reason)));
    }
    for (const cert of info.chain || []) {
      const panel = line(out, '', 'details');
      panel.className = 'mt-2';
      line(panel, cert.role + ' · ' + cert.source, 'summary');
      for (const [label, value] of [['Subject',cert.subject],['Issuer',cert.issuer],['Names',cert.names],
        ['Valid from',new Date(cert.from).toLocaleString()],['Valid until',new Date(cert.until).toLocaleString()],
        ['SHA-256',cert.fingerprint]]) {
        if (value) line(panel, label + ' · ' + value);
      }
      const pem = byId('f-upstream_ca_pem');
      if (!pem || !cert.pem) continue;
      const use = line(panel, 'Add to trusted upstream CAs', 'button');
      use.className = 'btn btn-sm mt-2';
      use.type = 'button';
      use.addEventListener('click', () => {
        const block = cert.pem.trim().replaceAll('\r', '');
        if (!pem.value.includes(block)) pem.value = (pem.value.trim() + '\n' + block + '\n').trimStart();
        pem.dispatchEvent(new Event('input', {bubbles:true}));
        use.disabled = true;
        use.textContent = 'Added to draft · save to apply';
      });
    }
  });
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
