const recordOrder = new Intl.Collator('en', {numeric:true, sensitivity:'base'});

// Editors are separate documents. Carry the view through the editor, then
// consume it on return, keeping the outer list when editing a member.
const listViews = (() => {
  const key = 'gate-list-views';
  const parent = document.querySelector('#record-editor [data-editor-close]')?.pathname;
  let views;
  try {
    views = JSON.parse(sessionStorage.getItem(key));
    if (!views?.[parent]) sessionStorage.removeItem(key);
  } catch { /* Navigation still works without browser storage. */ }
  function remember(table) {
    if (!table) return;
    const dialog = table.closest('#record-editor');
    const sort = table.querySelector('th[aria-sort]');
    const view = {
      column: sort.cellIndex, descending: sort.getAttribute('aria-sort') === 'descending',
      filter: table.closest('.card').querySelector('[data-filter]')?.value,
      left: table.parentElement.scrollLeft,
      top: (dialog ? dialog.scrollTop : window.scrollY) ? table.getBoundingClientRect().top : null
    };
    const next = views?.[parent] ? {[parent]:views[parent]} : {};
    next[table.dataset.list] = view;
    try { sessionStorage.setItem(key, JSON.stringify(next)); } catch {}
  }
  // Only confirmed row actions bubble past the confirmation handler.
  document.addEventListener('submit', event => remember(event.target.closest('table[data-list]')));
  document.addEventListener('click', event => {
    const row = event.target.closest('tr[data-edit]');
    if (!row || event.target.closest('button,form,input,select,label,summary') ||
        event.defaultPrevented || !window.getSelection().isCollapsed) return;
    const link = event.target.closest('a');
    if (link && (link.getAttribute('href') !== row.dataset.edit || event.ctrlKey || event.metaKey ||
                 event.altKey || event.shiftKey)) return;
    remember(row.closest('table[data-list]'));
    if (!link) location.assign(row.dataset.edit);
  });
  return views || {};
})();

// Move intact rows so filtering, dialogs and form state survive a sort.
for (const table of document.querySelectorAll('table[data-sort-by]')) {
  const body = table.tBodies[0];
  const headings = table.tHead.rows[0].cells;
  const view = listViews[table.dataset.list];
  let active = headings[view?.column] || headings[Number(table.dataset.sortBy)];
  let descending = view?.descending ?? table.hasAttribute('data-descending');
  function sortRows() {
    const column = active.cellIndex;
    const items = [];
    for (const row of body.rows) {
      if (row.hasAttribute('data-sort-fixed') || row.cells.length !== headings.length) continue;
      const cell = row.cells[column];
      const key = cell.dataset.sortValue ?? cell.firstElementChild?.dataset.time ?? cell.textContent.trim();
      items.push({row, key});
    }
    const ordered = [...items].sort((a,b) => recordOrder.compare(a.key, b.key) * (descending ? -1 : 1));
    if (ordered.some((item, index) => items[index] !== item)) {
      const fragment = document.createDocumentFragment();
      for (const item of ordered) fragment.append(item.row);
      body.append(fragment);
    }
    active.setAttribute('aria-sort', descending ? 'descending' : 'ascending');
  }
  for (const heading of headings) {
    const label = heading.textContent.trim();
    if (!label || heading.hasAttribute('data-no-sort')) continue;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'column-sort';
    button.title = 'Sort by ' + label;
    if (heading.querySelector('a')) button.setAttribute('aria-label', button.title);
    else button.append(...heading.childNodes);
    heading.append(button);
    button.addEventListener('click', () => {
      descending = active === heading && !descending;
      active.removeAttribute('aria-sort');
      active = heading;
      sortRows();
    });
  }
  table.addEventListener('rows-updated', event => {
    if (!event.detail || active.cellIndex >= event.detail.firstChanged) sortRows();
  });
  sortRows();
}

// The select stays the form's source of truth, including for location JSON.
function choiceList(select) {
  const panel = document.createElement('div');
  panel.className = 'choices';
  const label = select.labels?.[0];
  const title = select.getAttribute('aria-label') || label?.textContent.trim() || 'Options';
  panel.setAttribute('role', 'group');
  panel.setAttribute('aria-label', title);
  const search = document.createElement('input');
  search.type = 'search';
  search.className = 'form-control';
  search.placeholder = 'Search…';
  search.setAttribute('aria-label', 'Search ' + title);
  if (label && select.id) {
    search.id = select.id + '-search';
    label.htmlFor = search.id;
  }
  search.addEventListener('keydown', e => { if (e.key === 'Enter') e.preventDefault(); });
  const rows = document.createElement('div');
  rows.className = 'choice-rows';
  const status = document.createElement('div');
  status.className = 'choice-status';
  status.setAttribute('aria-live', 'polite');
  const update = () => {
    const query = search.value.trim().toLowerCase();
    let matches = 0;
    for (const row of rows.children) {
      row.hidden = !row.textContent.toLowerCase().includes(query);
      if (!row.hidden) matches++;
    }
    const count = select.selectedOptions.length;
    status.textContent = !rows.childElementCount ? 'No entries available' :
      (matches ? matches + ' shown' : 'No matches') + ' · ' + count + ' selected';
  };
  for (const option of [...select.options].sort((a, b) => recordOrder.compare(a.text, b.text))) {
    const row = document.createElement('label');
    const box = document.createElement('input');
    box.className = 'form-check-input';
    box.type = 'checkbox';
    box.checked = option.selected;
    box.disabled = option.disabled;
    box.addEventListener('change', () => {
      option.selected = box.checked;
      select.dispatchEvent(new Event('input', {bubbles:true}));
      select.dispatchEvent(new Event('change', {bubbles:true}));
      update();
    });
    row.append(box, document.createTextNode(option.text));
    rows.append(row);
  }
  search.addEventListener('input', update);
  panel.append(search, rows, status);
  if (select.nextElementSibling?.classList.contains('choices')) select.nextElementSibling.remove();
  select.hidden = true;
  select.after(panel);
  update();
}

function askAction(message, action = 'Continue', danger = false) {
  const dialog = document.querySelector('#action-dialog');
  if (dialog.open) return Promise.resolve(false);
  dialog.querySelector('h2').textContent = action;
  dialog.querySelector('p').textContent = message;
  const accept = dialog.querySelector('[value=accept]');
  accept.textContent = action;
  accept.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  dialog.returnValue = '';
  return new Promise(resolve => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue === 'accept'), {once:true});
    dialog.showModal();
  });
}

(() => {
  document.querySelectorAll('select[multiple]').forEach(choiceList);
  const editor = document.querySelector('#record-editor');
  if (editor) {
    editor.showModal();
    editor.addEventListener('cancel', event => {
      event.preventDefault();
      editor.querySelector('[data-editor-close]').click();
    });
  }
  for (const [selector, item] of [['[data-proxies]', 'proxy'], ['[data-domains]', 'domain']]) {
    const list = document.querySelector(selector);
    if (!list) continue;
    const blank = list.lastElementChild.cloneNode(true);
    const field = blank.querySelector('input');
    field.removeAttribute('id');
    field.defaultValue = '';
    field.value = '';
    document.querySelector('[data-add-' + item + ']').addEventListener('click', () => {
      const row = blank.cloneNode(true);
      list.append(row);
      row.querySelector('input').focus();
    });
    list.addEventListener('click', event => {
      if (!event.target.closest('[data-remove-' + item + ']')) return;
      const row = event.target.closest('.input-group');
      if (list.childElementCount > 1) row.remove();
      else row.querySelector('input').value = '';
      if (item === 'domain') list.querySelector('input').id = 'f-domains';
    });
  }
  const cert = document.querySelector('#f-certificate_id');
  const automatic = cert?.querySelector('option[value="auto"]');
  if (automatic) {
    const domains = document.querySelector('[data-domains]');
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
      const names = [...domains.querySelectorAll('input')].map(field => field.value.trim()).filter(Boolean);
      const key = JSON.stringify(names);
      if (!names.length || key === last) return;
      last = key;
      const current = ++revision;
      hint.textContent = 'Checking certificates…';
      const body = new URLSearchParams({_csrf: cert.form.elements._csrf.value});
      names.forEach(value => body.append('domains[]', value));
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
    domains.addEventListener('click', event => {
      if (event.target.closest('[data-remove-domain]')) { reset(); preview(); }
    });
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
  for (const button of document.querySelectorAll('[data-upload-preset]')) {
    button.addEventListener('click', () => {
      const form = button.form;
      const buffer = form.querySelector('#f-client_body_buffer_size');
      const enabled = form.querySelector('input[name="tuning[client_body_buffer_size][enabled]"]');
      const buffering = form.querySelector('input[type="checkbox"][name="proxy_request_buffering"]');
      if (!buffer || !enabled || !buffering) return;
      enabled.checked = true;
      enabled.dispatchEvent(new Event('change'));
      buffer.value = button.dataset.uploadPreset === 'upload' ? '256k' : '128k';
      buffering.checked = button.dataset.uploadPreset !== 'streaming';
    });
  }
  for (const row of document.querySelectorAll('.proxy-tuning')) {
    const toggle = row.querySelector('[type=checkbox]');
    const value = row.querySelector('[type=text]');
    const sync = () => { value.readOnly = !toggle.checked; };
    toggle.addEventListener('change', sync);
    sync();
  }
  const logic = document.getElementById('f-logic');
  const rule = document.getElementById('f-default_rule');
  if (logic && rule) {
    const update = () => {
      document.getElementById('or-warning').hidden = logic.value !== 'or' || !rule.querySelector('input[value=allow]:checked');
    };
    [logic, rule].forEach(field => field.addEventListener('change', update));
    update();
  }
  // Intercept before the sealed form handler. Replay with the original submitter
  // so actions with a name/value and validation behave exactly like a normal click.
  const approved = new WeakSet();
  document.addEventListener('submit', async event => {
    const form = event.target;
    const button = event.submitter;
    if (approved.delete(form)) return;
    let message = button?.dataset.confirm;
    let danger = button?.classList.contains('btn-danger') || button?.classList.contains('btn-outline-danger');
    if (form.hasAttribute('data-confirm-lock')) {
      const fields = form.elements;
      const duration = form.querySelector('[data-duration]');
      danger = fields.type.value === 'hard';
      message = fields.type.selectedOptions[0].text + ' for ' + fields.rule.value + ' (' + fields.scope.value + ')?' +
        (danger ? ' This may immediately block your own access.' : '');
      if (duration) fields.expires_at.value = +duration.value ? Math.floor(Date.now()/1000) + Number(duration.value) : 0;
    } else if (form.hasAttribute('data-remove-lock')) {
      message = 'Remove this rule for ' + form.dataset.removeLock + '?';
    } else if (form.id === 'monitoring-collection') {
      const enabled = form.querySelector('#monitoring-enabled');
      if (enabled.defaultChecked && !enabled.checked) {
        danger = true;
        message = 'Turning off monitoring stops all access logs, dashboard metrics and Prometheus. Requests during this time cannot be recovered. Saved logs and your logging preferences are kept.';
      }
    } else if (form.id === 'metrics-key-form') {
      const key = form.querySelector('#metrics-key-required');
      if (key.defaultChecked && !key.checked) {
        danger = true;
        message = 'Allow access without an API key? When monitoring is on, anyone allowed by the network rules can read metrics, host names and certificate names.';
      }
    }
    if (!message) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    const disabling = form.id === 'monitoring-collection';
    if (!await askAction(message, disabling ? 'Turn off monitoring' : button?.textContent.trim() || 'Continue', danger)) {
      if (disabling) form.querySelector('#monitoring-enabled').checked = true;
      return;
    }
    approved.add(form);
    try { form.requestSubmit(button || undefined); } finally { approved.delete(form); }
  }, true);
  // Preserve the original submitter through both the warning and the secure prompt.
  const credentials = document.querySelector('#credential-dialog');
  credentials.querySelector('[value=cancel]').addEventListener('click', () => credentials.close('cancel'));
  const submitting = new WeakSet();
  const confirmed = new WeakSet();
  async function confirmAction(event) {
    const form = event.target;
    if (form.method !== 'post' || confirmed.delete(form) || event.defaultPrevented) return;
    const button = event.submitter;
    const target = new URL(form.getAttribute('action') || location.href, location.href);
    const path = target.pathname;
    const action = button?.name === 'action' ? button.value : form.querySelector('input[name=action]')?.value || '';
    const edit = /^\/(hosts|streams)\/\d+$/.test(path);
    const sensitive = edit || /^\/(hosts|streams)(\/\d+\/(delete|rollback))?$/.test(path) ||
      /^\/(users|members|user_lists|lists|settings)(\/|$)/.test(path) ||
      (credentials.dataset.admin === '1' && /^\/locks(\/|$)/.test(path)) ||
      /^\/(config|migration|monitoring(\/allow)?)$/.test(path) ||
      (path === '/updates' && !['check', 'check_patch', 'check_gems'].includes(action)) ||
      (/^\/certificates\/\d+\/(delete|replace)$/.test(path) && !form.querySelector('[name=inspect]:checked'));
    if (!sensitive) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (submitting.has(form) || credentials.open || target.origin !== location.origin) return;
    submitting.add(form);
    try {
      let required = true;
      if (edit) {
        const data = new FormData(form);
        data.set('resource_path', path);
        const response = await fetch('/resource-confirmation', {method:'POST', body:data, redirect:'error'});
        if (response.ok) required = (await response.json()).required !== false;
      }
      if (required) {
        const label = button?.textContent.trim() || 'Save changes';
        document.querySelector('#credential-action').textContent = label + ' · ' + path;
        credentials.returnValue = 'cancel';
        credentials.showModal();
        await new Promise(resolve => credentials.addEventListener('close', resolve, {once:true}));
        if (credentials.returnValue !== 'accept') return;
        const fields = {path, action, password:document.querySelector('#credential-password').value,
                        code:document.querySelector('#credential-code')?.value || ''};
        credentials.querySelector('form').reset();
        const proof = await window.sealAction(fields, form.elements._csrf.value);
        form.querySelector('[name=_confirmation]')?.remove();
        const box = document.createElement('input');
        box.type = 'hidden';
        box.name = '_confirmation';
        box.value = proof;
        form.append(box);
      }
      approved.add(form);
      confirmed.add(form);
      form.requestSubmit(button || undefined);
    } catch {
      alert('Could not confirm this action. Nothing was saved. Check your connection and try again.');
    } finally {
      credentials.querySelector('form').reset();
      approved.delete(form);
      confirmed.delete(form);
      submitting.delete(form);
    }
  }
  // Sealed editors encrypt at the target. For other forms let client-side
  // validation (including custom location checks) finish before prompting.
  document.addEventListener('submit', event => {
    if (event.target.hasAttribute('data-sealed')) confirmAction(event);
  }, true);
  document.addEventListener('submit', event => {
    if (!event.target.hasAttribute('data-sealed')) confirmAction(event);
  });
})();
(() => {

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
        status.textContent = [domain, report.message, ...(report.findings || [])].join(' · ');
        if (report.url) {
          const link = document.createElement('a');
          link.href = report.url;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          link.textContent = 'Open public report';
          status.append(' ', link);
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
  const metrics = document.querySelector('[data-metrics-url]');
  if (metrics) {
    metrics.href = 'http://' + location.hostname + ':' + metrics.dataset.metricsUrl + '/metrics';
    metrics.textContent = metrics.href;
  }
  document.getElementById('copy-metrics-key')?.addEventListener('click', async () => {
    const key = document.getElementById('metrics-key');
    const status = document.getElementById('metrics-copy-status');
    try {
      await navigator.clipboard.writeText(key.value);
    } catch {
      key.type = 'text';
      key.focus();
      key.select();
      key.addEventListener('blur', () => { key.type = 'password'; }, {once:true});
      let copied = false;
      try { copied = document.execCommand('copy'); } catch {}
      if (!copied) {
        status.textContent = 'Key selected. Use your browser’s Copy command.';
        return;
      }
      key.blur();
    }
    status.textContent = 'API key copied.';
  });
  const root = document.documentElement;
  const theme = document.querySelector('#theme');
  const pref = localStorage.getItem('nrg-mode');
  root.dataset.bsTheme = pref || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  theme?.addEventListener('click', () => {
    root.dataset.bsTheme = root.dataset.bsTheme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('nrg-mode', root.dataset.bsTheme);
  });
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  for (const elem of document.querySelectorAll('time[data-time]')) {
    const date = new Date(Number(elem.dataset.time)*1000);
    if (!isNaN(date)) {
      elem.dateTime = date.toISOString();
      elem.textContent = date.toLocaleString();
      elem.title = zone;
    }
  }
  document.querySelector('[data-back]')?.addEventListener('click', () => history.back());
  document.querySelector('[data-filter]')?.addEventListener('input', event => {
    const value = event.target.value.trim().toLowerCase();
    for (const row of document.querySelectorAll('[data-row]')) row.hidden = !row.textContent.toLowerCase().includes(value);
  });
  for (const table of document.querySelectorAll('table[data-list]')) {
    const view = listViews[table.dataset.list];
    if (!view) continue;
    const filter = table.closest('.card').querySelector('[data-filter]');
    if (filter && view.filter) {
      filter.value = view.filter;
      filter.dispatchEvent(new Event('input'));
    }
    // Measure against the table so the saved banner doesn't push rows down.
    table.parentElement.scrollLeft = view.left;
    if (view.top !== null) {
      const scroller = table.closest('#record-editor') || window;
      scroller.scrollBy({top:table.getBoundingClientRect().top - view.top, behavior:'instant'});
    }
  }
  const hostType = document.querySelector('#f-type');
  if (hostType?.querySelector('option[value="proxy"]')) {
    const passthrough = document.querySelector('[name=acme_passthrough]');
    const port = document.getElementById('f-acme_port');
    const forward = document.getElementById('f-port');
    const scheme = document.getElementById('f-scheme');
    const version = document.getElementById('f-upstream_http_version');
    const websocket = hostType.form.elements.websockets;
    const readTimeout = document.getElementById('f-proxy_read_timeout');
    const syncNewTimeout = () => {
      if (hostType.form.hasAttribute('data-new-host') && readTimeout &&
          ['3600s', '120s'].includes(readTimeout.value)) {
        readTimeout.value = websocket.checked ? '3600s' : '120s';
      }
    };
    websocket.addEventListener('change', syncNewTimeout);
    const fields = hostType.form.elements;
    const force = fields.force_ssl;
    const hint = document.getElementById('upstream-version-hint');
    const probe = document.getElementById('test-upstream');
    if (probe) {
      const result = document.getElementById('probe-result');
      const risk = document.getElementById('upstream-risk');
      const accept = risk.querySelector('input');
      const verify = hostType.form.querySelector('input[type=checkbox][name=upstream_verify]');
      let revision = 0;
      const wsPath = document.getElementById('probe-ws-path');
      let manual = !hostType.form.hasAttribute('data-new-host');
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
        probe.closest('[data-proxy-only]').hidden = !proxy;
        verify.closest('.col-md-6').hidden = !proxy;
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
        } catch { result.textContent = 'Test failed. Check your session and try again.'; }
        finally { probe.disabled = false; }
      });
    }
    const clientVersions = [fields.http2, fields.http3];
    fields.http2.addEventListener('change', () => {
      if (!fields.http2.checked) fields.http3.checked = false;
    });
    fields.http3.addEventListener('change', () => {
      if (fields.http3.checked) fields.http2.checked = true;
    });
    const syncProtocols = () => {
      const proxy = hostType.value === 'proxy';
      // Managers cannot edit locations. Only two aggregate flags are exposed.
      let locationsTLS = hint.dataset.locationTls === 'true';
      let basic = hint.dataset.locationBasic === 'true';
      if (fields.locations) {
        try {
          const routes = JSON.parse(fields.locations.value || '[]');
          locationsTLS = routes.every(route => route.scheme === 'https');
          basic = routes.some(route => route.access?.login === 'basic');
        } catch { return; } // Leave the selection intact during incomplete JSON edits.
      }
      const secure = hostType.value === 'management' || force.checked || (proxy && basic) ||
        !['', 'none'].includes(fields.login.value) || Number(fields.certificate_id.value) > 0;
      for (const toggle of clientVersions) {
        if (toggle.disabled === !secure) continue;
        if (!secure) {
          toggle.dataset.preference = String(toggle.checked);
          toggle.checked = false;
        } else {
          toggle.checked = toggle.dataset.preference !== 'false';
        }
        toggle.disabled = !secure;
      }
      if (secure && fields.http3.checked) fields.http2.checked = true;
      version.disabled = !proxy || !secure || scheme.value !== 'https' || !locationsTLS;
      if (proxy && version.disabled) version.value = '1.1';
      syncNewTimeout();
    };
    for (const field of [version, scheme, force, fields.login, fields.certificate_id, fields.locations]) {
      field?.addEventListener('change', syncProtocols);
    }
    fields.certificate_id.addEventListener('input', syncProtocols);
    fields.locations?.addEventListener('input', syncProtocols);
    const routing = document.getElementById('acme-routing');
    const consoleHint = document.getElementById('console-port-hint');
    const conflict = document.getElementById('console-conflict');
    let previousForce;
    const describePorts = () => {
      if (!routing || !port || !forward || !scheme) return;
      if (consoleHint) consoleHint.hidden = hostType.value !== 'proxy' || scheme.value !== 'https' || forward.valueAsNumber !== 81;
      const same = port.value && port.value === forward.value;
      routing.textContent = `HTTP-01 only → HTTP port ${port.value || '—'} without the destination folder. ` +
        `Application → ${scheme.value.toUpperCase()} port ${forward.value || '—'}.` +
        (same ? ' Both ports match. Change the application port under General → Forward port if needed.' : '');
      routing.classList.toggle('text-warning', Boolean(same));
    };
    [port, forward, scheme].forEach(field => field?.addEventListener('input', describePorts));
    const filter = () => {
      const proxy = hostType.value === 'proxy';
      const consoleHost = hostType.value === 'management';
      const form = hostType.form;
      form.querySelectorAll('[data-console-only]').forEach(node => { node.hidden = !consoleHost; });
      form.querySelectorAll('[data-non-console]').forEach(node => { node.hidden = consoleHost; });
      // Keep unsaved settings intact if the operator switches back to a proxy.
      if (consoleHost) {
        previousForce ??= force.checked;
        force.checked = true;
      } else if (previousForce !== undefined) {
        force.checked = previousForce;
        previousForce = undefined;
      }
      force.disabled = consoleHost;
      syncProtocols();
      if (conflict) {
        const blocked = consoleHost && (document.getElementById('f-manager_ids').selectedOptions.length > 0 ||
          form.elements.advanced.value.trim() !== '' || !/^\s*\[\s*\]\s*$/.test(form.elements.locations.value));
        conflict.hidden = !blocked;
        form.querySelector('[type=submit]').disabled = blocked;
      }
      document.querySelectorAll('[data-proxy-only]').forEach(node => { node.hidden = !proxy; });
      describePorts();
      if (port) {
        port.closest('.col-md-6').hidden = !proxy || !passthrough.checked;
        port.required = proxy && passthrough.checked;
        port.disabled = !port.required;
        port.min = '1';
        port.max = '65535';
      }
      for (const [type, keys] of Object.entries({proxy:['target','port','scheme','upstream_http_version','upstream_verify','upstream_host','upstream_tls_name','upstream_ca_pem','websockets','cache','proxy_redirect','proxy_buffering','acme_passthrough','forward_auth'],redirect:['redirect_url','redirect_code','preserve_path']})) {
        keys.forEach(key => { document.querySelector('[name="'+key+'"]')?.closest('.col-md-6')?.toggleAttribute('hidden',hostType.value !== type); });
      }
    };
    passthrough?.addEventListener('change', filter);
    hostType.addEventListener('change',filter);
    filter();
  }
})();
(() => {
  function showFields(selector, mapping) {
    const field = document.querySelector(selector);
    if (!field) return;
    function update() {
      for (const [key, values] of Object.entries(mapping)) {
        const input = document.getElementById('f-'+key);
        if (input) input.closest('.col-md-6, .col-12').hidden = !values.includes(field.value);
      }
    }
    field.addEventListener('change', update);
    update();
  }
  function updateAvailability() {
    const form = document.querySelector('.resource-editor');
    if (!form?.elements.offline_action) return;
    const proxy = form.elements.type.value === 'proxy';
    for (const mode of ['offline', 'maintenance']) {
      const action = form.elements[mode+'_action'];
      const fields = {action: true, scheme: action.value === 'target', target: action.value === 'target',
        port: action.value === 'target', html: ['html', 'target'].includes(action.value)};
      for (const [key, visible] of Object.entries(fields)) {
        const input = form.elements[mode+'_'+key];
        input.closest('.col-md-6, .col-12').hidden = !proxy || !visible;
        // Submit stored choices even when maintenance is off, but don't
        // require fields for options not currently displayed.
        input.required = proxy && visible && ['target','port'].includes(key);
      }
    }
  }
  for (const input of document.querySelectorAll('#f-type, #f-offline_action, #f-maintenance_action, input[type="checkbox"][name="maintenance_enabled"]')) {
    input.addEventListener('change', updateAvailability);
  }
  updateAvailability();

  const urlMode = document.getElementById('f-access_log_url');
  if (urlMode) {
    const updatePaths = () => {
      const hidden = urlMode.value !== 'allowlist';
      document.getElementById('access-log-allowlist').hidden = hidden;
      document.getElementById('f-access_log_paths').disabled = hidden;
    };
    urlMode.addEventListener('change', updatePaths);
    updatePaths();
  }
  showFields('#f-default_site', {default_redirect_url:['redirect'], default_html:['html']});
  showFields('#f-login', {
    user_list_ids:['basic','gui','gui_totp'],
    otp_bypass_ids:['gui','gui_totp','totp'],
    new_key:['totp']
  });
})();

(() => {
  const dot = document.getElementById('restart-dot');
  // The dashboard already gets this state with each monitoring sample.
  if (dot && !document.getElementById('monitoring')) {
    const restarting = !!document.querySelector('[data-restarting]');
    const destination = location.pathname === '/backups' ? '/backups' : '/updates';
    const busy = !!document.querySelector('[data-update-busy]');
    const certificateNotice = document.querySelector('[data-certificate-busy]');
    const managedButtons = document.querySelectorAll('[data-managed-restart]');
    let active = restarting || busy || dot.hasAttribute('data-busy');
    let timer, pending;
    const refresh = async () => {
      if (document.hidden || pending) return;
      clearTimeout(timer);
      pending = true;
      try {
        const response = await fetch('/updates/status', {cache:'no-store', redirect:'manual'});
        if (response.type === 'opaqueredirect' || [401, 403].includes(response.status)) {
          active = false;
          if (busy || restarting) location.replace(destination);
          return;
        }
        if (!response.ok) return;
        const status = await response.json();
        dot.hidden = !status.required.length;
        active = status.busy || status.restarting;
        if (certificateNotice) certificateNotice.hidden = !status.certificate_busy;
        for (const button of managedButtons) {
          button.disabled = !!(active || status.certificate_busy);
        }
        if (busy && !active && !status.required.length && /^#runtime-(ruby|nginx)$/.test(location.hash)) {
          location.reload();
        } else if ((busy && !active) || (restarting && !status.restarting)) {
          location.replace(destination);
        }
      } catch { /* The listener may be down while the service starts. */ }
      finally {
        pending = false;
        if ((active || certificateNotice) && !document.hidden) timer = setTimeout(refresh, active ? 5000 : 15000);
      }
    };
    if (active || certificateNotice) timer = setTimeout(refresh, active ? (restarting ? 5000 : 2500) : 15000);
    document.addEventListener('visibilitychange', refresh);
  }
  const source = document.querySelector('#update-source');
  if (!source) return;
  const syncTag = () => {
    const custom = source.value === 'custom';
    document.querySelector('#release-tag').hidden = !custom;
    document.querySelector('#update-tag').required = custom;
  };
  source.addEventListener('change', syncTag);
  syncTag();
})();

(() => {
  const badges = document.querySelectorAll('[data-cert-status]');
  if (!badges.length) return;
  async function check() {
    try {
      if (document.hidden) return;
      const response = await fetch('/certificates/status', {cache:'no-store', redirect:'error'});
      if (!response.ok) return;
      const statuses = await response.json();
      let changed = false;
      for (const badge of badges) {
        const value = statuses[badge.dataset.certStatus];
        if (!value || value === badge.textContent) continue;
        changed = true;
        badge.textContent = value;
        if (badge.classList.contains('badge')) badge.className = 'badge bg-' +
          (value === 'ready' ? 'green' : value === 'error' ? 'red' : 'orange') + '-lt';
      }
      if (changed) document.querySelector('table[data-sort-by]')?.dispatchEvent(new CustomEvent('rows-updated', {detail:{firstChanged:3}}));
    } catch { /* Retry without interrupting an open form. */ }
    finally { setTimeout(check, 5000); }
  }
  setTimeout(check, 2000);
})();
