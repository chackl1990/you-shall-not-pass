// Management tables, filtering, local times and theme.
// Keep form handlers separate. This console confirms changes with one-time codes.
(() => {
const recordOrder = new Intl.Collator('en', {numeric:true, sensitivity:'base'});

// Editors are separate documents. Carry the view through the editor, then
// consume it on return, keeping the outer list when editing a member.
const listViews = (() => {
  const key = 'gate-list-views';
  const parent = document.querySelector('#record-editor .btn-close')?.pathname;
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
  document.addEventListener('submit', event => remember(event.target.closest('#credential-dialog')
    ? document.querySelector('table[data-list]') : event.target.closest('table[data-list]')));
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

// Location overrides use the same keyboard-accessible, searchable list.
window.choiceList = choiceList;
document.querySelectorAll('select[multiple]').forEach(choiceList);
  const editor = document.querySelector('#record-editor');
  if (editor) {
    editor.showModal();
    editor.addEventListener('cancel', event => {
      event.preventDefault();
      editor.querySelector('.btn-close').click();
    });
  }

  if (new URLSearchParams(location.search).get('saved') === '1') {
    const saved = document.createElement('div');
    saved.className = 'alert alert-success';
    saved.setAttribute('role','status');
    saved.textContent = 'Changes saved.';
    document.querySelector('main .page-header')?.after(saved);
  }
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

// Authenticated overview only. Keep at most a minute in this tab, never
// store responses, and stop on session expiry or disabled monitoring.
(() => {
  const panel = document.getElementById('live-monitoring');
  if (!panel) return;
  const state = document.getElementById('monitor-state');
  const detail = document.getElementById('monitor-detail');
  const stamp = document.getElementById('monitor-updated');
  const values = document.getElementById('monitor-sample');
  const count = new Intl.NumberFormat(undefined, {maximumFractionDigits: 2});
  const charts = [...panel.querySelectorAll('[data-chart]')].map(line => ({
    line, name: line.dataset.chart, points: [],
    label: panel.querySelector('[data-rate="' + line.dataset.chart + '"]')
  }));
  function bytes(n) {
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let unit = 0;
    while (n >= 1024 && unit < units.length - 1) { n /= 1024; unit++; }
    return count.format(n) + ' ' + units[unit];
  }
  function display(key, n) {
    if (!Number.isFinite(n) || n < 0) return '—';
    if (key === 'sent' || key === 'received') return bytes(n);
    return count.format(n) + (key.endsWith('_ms') || key === 'request_p95' ? ' ms' : '');
  }

  let previous, timer, pending, stopped = false;
  function reset() {
    previous = null;
    for (const chart of charts) {
      chart.points = [];
      chart.line.setAttribute('points', '');
      chart.label.textContent = '—';
    }
  }
  function rates(sample) {
    const seconds = previous && sample.at - previous.at;
    if (!sample.traffic || !seconds || seconds < 0 || seconds > 12 ||
        charts.some(c => sample.traffic[c.name] < previous.traffic[c.name])) {
      reset();
    }
    if (previous) {
      for (const chart of charts) {
        const rate = (sample.traffic[chart.name] - previous.traffic[chart.name]) / seconds;
        if (!Number.isFinite(rate)) continue;
        chart.label.textContent = display(chart.name, rate) + '/s';
        chart.points.push({at: sample.at, rate});
        chart.points = chart.points.filter(p => p.at >= sample.at - 60);
        const scale = Math.max(1, ...chart.points.map(p => p.rate));
        chart.line.setAttribute('points', chart.points.map(p =>
          (360 - (sample.at - p.at) * 6) + ',' + (60 - p.rate / scale * 56)
        ).join(' '));
      }
    }
    previous = sample.traffic ? sample : null;
  }
  function show(label, color, text) {
    state.textContent = label;
    state.className = 'badge bg-' + color + '-lt';
    detail.textContent = text;
    if (values.hidden) { stamp.textContent = ''; reset(); }
  }
  function render(sample) {
    values.hidden = !sample.connections;
    if (sample.state === 'disabled') {
      stopped = true;
      show('Disabled', 'secondary', 'Monitoring is off or no supported monitoring configuration is mounted.');
      return;
    }
    if (values.hidden || !Number.isSafeInteger(sample.at)) throw new Error();
    const status = sample.traffic ? 'Live' : 'Connections only';
    const note = sample.state === 'partial' ? 'Native traffic data unavailable. ' :
      sample.native ? '' : 'Native traffic counters are off. ';
    show(status, sample.state === 'partial' ? 'orange' : 'green', note +
      (sample.scrape ? 'The /metrics endpoint is enabled. Check source and key restrictions in Monitoring.' :
        'The /metrics endpoint is off.'));
    stamp.textContent = 'Updated ' + new Date(sample.at * 1000).toLocaleTimeString();
    for (const item of panel.querySelectorAll('[data-native]')) item.hidden = !sample.traffic;
    for (const elem of panel.querySelectorAll('[data-metric]')) {
      const field = elem.dataset.metric;
      elem.textContent = display(field, sample.traffic?.[field] ?? sample.connections[field]);
    }
    for (const elem of document.querySelectorAll('[data-extra]')) {
      const [group, field] = elem.dataset.extra.split('.');
      const value = sample[group]?.[field];
      elem.textContent = !Number.isFinite(value) ? '—' :
        (field.endsWith('_bytes') || field === '3' || field === '4' ? bytes(value) : count.format(value));
    }
    rates(sample);
  }

  if (document.getElementById('live-traffic')) {
    document.addEventListener('ysnp:sample', event => {
      try { render(event.detail); } catch {
        values.hidden = true;
        show('Unavailable', 'orange', 'No current Angie sample. Retrying automatically.');
      }
    });
    return;
  }
  async function poll() {
    if (pending || stopped || document.hidden) return;
    const controller = new AbortController();
    pending = controller;
    const deadline = setTimeout(() => controller.abort(), 4000);
    try {
      const reply = await fetch('/api/monitoring', {
        cache: 'no-store', credentials: 'same-origin', redirect: 'error', signal: controller.signal
      });
      if ([401, 403].includes(reply.status) || reply.headers.get('Content-Type')?.startsWith('text/html')) {
        stopped = true;
        values.hidden = true;
        show('Session expired', 'orange', 'Sign in again to see live monitoring.');
        return;
      }
      if (!reply.ok) throw new Error();
      render(await reply.json());
    } catch {
      values.hidden = true;
      show('Unavailable', 'orange', 'No current Angie sample. Retrying automatically.');
    } finally {
      clearTimeout(deadline);
      pending = null;
      if (!stopped && !document.hidden) timer = setTimeout(poll, values.hidden ? 10000 : 3000);
    }
  }
  document.addEventListener('visibilitychange', () => {
    clearTimeout(timer);
    if (document.hidden) { pending?.abort(); reset(); }
    else poll();
  });
  poll();
})();

{
  const auto = document.getElementById('auto-refresh');
  if (auto && location.pathname === '/logs') {
    auto.checked = sessionStorage.getItem('log-refresh') === 'on';
    auto.addEventListener('change', () => sessionStorage.setItem('log-refresh', auto.checked ? 'on' : 'off'));
    setInterval(() => {
      if (auto.checked && !document.hidden && !window.getSelection().toString() && !document.activeElement?.matches('input:not([type=checkbox]), select')) location.reload();
    }, 15000);
  }
}

// One signed form per table. Bind the row version and action when opening
// the dialog, then encrypt them with the confirmation on submission.
(() => {
  const dialog = document.querySelector('#credential-dialog');
  if (!dialog) return;
  const form = dialog.querySelector('form');
  const label = dialog.querySelector('#confirm-message');
  const title = dialog.querySelector('#confirm-title');
  const auth = dialog.querySelector('[data-credentials]');
  const submit = dialog.querySelector('button[type=submit]');
  const table = document.querySelector('table[data-list]');
  const clear = () => {
    for (const input of auth.querySelectorAll('input')) input.value = '';
  };
  dialog.addEventListener('close', clear);
  dialog.querySelector('[data-cancel]').addEventListener('click', () => dialog.close());
  table?.addEventListener('click', event => {
    const button = event.target.closest('button[data-operation]');
    if (!button || form.dataset.busy) return;
    const row = button.closest('[data-row]');
    const action = button.dataset.operation;
    form.elements.namedItem('id').value = row.dataset.id;
    form.elements.namedItem('revision').value = row.dataset.version;
    form.elements.namedItem('action').value = action;
    const target = row.dataset.label || '#' + row.dataset.id;
    const caption = button.getAttribute('aria-label') || button.textContent.trim();
    const requiresConfirmation = !['refresh', 'revoke'].includes(action);
    const credentials = requiresConfirmation && !!auth.querySelector('input');
    const messages = {
      enable: 'Enable “' + target + '”?',
      disable: 'Disable “' + target + '”? Requests to this host will no longer be routed.',
      maintenance_on: 'Enable maintenance mode for “' + target + '”? The saved maintenance response will replace the upstream while the host is enabled.',
      maintenance_off: 'Disable maintenance mode for “' + target + '”? The upstream will handle requests while the host is enabled.',
      delete: caption + ' “' + target + '”? This cannot be undone.',
      revoke: 'Revoke all active browser grants for “' + target + '”?',
      refresh: 'Refresh the entries in “' + target + '” now?'
    };
    if (!Object.hasOwn(messages, action)) return;
    clear();
    auth.hidden = !credentials;
    for (const input of auth.querySelectorAll('input')) input.required = credentials;
    title.textContent = caption;
    label.textContent = messages[action];
    submit.textContent = caption;
    const style = ['delete', 'revoke'].includes(action) ? 'danger'
      : ['maintenance_on', 'disable'].includes(action) ? 'warning'
      : action === 'refresh' ? 'primary' : 'success';
    submit.className = 'btn btn-' + style;
    dialog.showModal();
    const focus = credentials && auth.querySelector('input');
    (focus || submit).focus();
  });
})();

function askAction(message, action = 'Continue', danger = false) {
  const dialog = document.querySelector('#action-dialog');
  if (!dialog) return Promise.resolve(window.confirm(message));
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

// Progressive domain and trusted proxy inputs. A single named text area
// keeps the original query format and allows pasting several entries.
(() => {
  for (const [field, group, item] of [['domains','domains','domain'],['trusted_proxies','proxies','proxy']]) {
    const source = document.querySelector('form.resource-editor textarea#f-' + field);
    if (!source) continue;
    const list = document.createElement('div');
    list.dataset[group] = '';
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn btn-sm';
    button.setAttribute('data-add-' + item, '');
    button.textContent = '+ Add ' + item;
    const inputs = () => [...list.querySelectorAll('input')];
    const sync = () => {
      const fields = inputs();
      fields[0].id = 'f-' + field;
      source.value = fields.map(e => e.value.trim()).filter(Boolean).join('\n');
      source.dispatchEvent(new Event('input'));
    };
    const finish = () => source.dispatchEvent(new Event('change'));
    function add(value) {
      const group = document.createElement('div');
      group.className = 'input-group mb-2';
      const input = document.createElement('input');
      input.className = 'form-control';
      input.autocapitalize = 'none';
      input.spellcheck = false;
      input.value = value;
      input.setAttribute('aria-label', item === 'domain' ? 'Domain or source' : 'Trusted proxy');
      input.addEventListener('input', sync);
      input.addEventListener('change', finish);
      input.addEventListener('paste', event => {
        const text = event.clipboardData?.getData('text') || '';
        const entries = text.split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
        if (entries.length < 2) return;
        event.preventDefault();
        input.value = entries.shift();
        for (const entry of entries) add(entry);
        sync();
        finish();
      });
      const remove = document.createElement('button');
      remove.className = 'btn btn-outline-secondary';
      remove.type = 'button';
      remove.textContent = 'Remove';
      remove.setAttribute('data-remove-' + item, '');
      remove.addEventListener('click', () => {
        if (list.childElementCount > 1) group.remove();
        else input.value = '';
        sync();
        finish();
      });
      group.append(input, remove);
      list.append(group);
      return input;
    }
    source.id = field + '-source';
    source.hidden = true;
    source.after(list, button);
    for (const value of source.value.split('\n')) add(value.trim());
    inputs()[0].id = 'f-' + field;
    button.addEventListener('click', () => add('').focus());
  }
})();

// Changing collection takes effect immediately, independently of scrape access.
(() => {
  const form = document.getElementById('monitoring-collection');
  const enabled = document.getElementById('monitoring-enabled');
  if (!form || !enabled?.defaultChecked) return;
  let accepted = false;
  form.addEventListener('submit', async event => {
    if (enabled.checked || accepted) return;
    event.preventDefault();
    const message = 'Turning off monitoring stops all access logs, dashboard metrics and Prometheus. Requests during this time cannot be recovered. Saved logs and your logging preferences are kept.';
    if (!await askAction(message, 'Turn off monitoring', true)) {
      enabled.checked = true;
      return;
    }
    accepted = true;
    try { form.requestSubmit(event.submitter || undefined); } finally { accepted = false; }
  });
})();
