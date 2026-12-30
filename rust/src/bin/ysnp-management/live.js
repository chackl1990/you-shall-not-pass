// Dashboard traffic and the administrator's Angie panel share a request.
// Always clear old totals and remove rows when access is revoked.
(() => {
  const panel = document.getElementById('live-traffic');
  if (!panel) return;
  const status = document.getElementById('traffic-window');
  const countries = document.getElementById('traffic-countries');
  const rejected = document.getElementById('rejected-tls');
  const formatter = new Intl.NumberFormat(undefined, {maximumFractionDigits: 3});
  const region = typeof Intl.DisplayNames === 'function' ?
    new Intl.DisplayNames(undefined, {type: 'region'}) : null;
  let active, timer, stopped = false;

  function display(key, number) {
    if (!Number.isFinite(number) || number < 0) return '—';
    if (key === 'average_ms') return formatter.format(number) + ' ms';
    if (!['bytes','received','bytes_per_second','received_per_second'].includes(key)) return formatter.format(number);
    const units = ['B','KiB','MiB','GiB','TiB'];
    let i = 0;
    while (number >= 1024 && i < units.length - 1) { number /= 1024; i++; }
    return formatter.format(number) + ' ' + units[i];
  }

  function render(data, message) {
    const restart = document.getElementById('restart-dot');
    if (restart && data) restart.hidden = !data.restart_required;
    const traffic = data?.traffic;
    status.textContent = message || (traffic ? 'Last ' + traffic.window_seconds + ' seconds · ' +
      new Date(data.at * 1000).toLocaleTimeString() : 'No current traffic sample');
    for (const cell of panel.querySelectorAll('[data-traffic]')) {
      const field = cell.dataset.traffic;
      cell.textContent = display(field, traffic?.[field]);
    }
    for (const row of panel.querySelectorAll('[data-traffic-host]')) {
      const item = data?.hosts?.[row.dataset.trafficHost];
      if ((stopped || traffic) && !item) { row.remove(); continue; }
      for (const cell of row.querySelectorAll('[data-host-field]')) {
        const name = cell.dataset.hostField;
        cell.textContent = display(name, item?.[name]);
      }
    }
    if (countries) {
      rejected.textContent = display('tls', data?.tls_handshakes_rejected);
      const rows = document.createDocumentFragment();
      for (const [iso, values] of Object.entries(data?.countries || {}).sort(([a],[b]) => a.localeCompare(b))) {
        if (!/^[A-Z]{2}$/.test(iso)) continue;
        const row = document.createElement('tr');
        const label = document.createElement('td');
        label.textContent = (region?.of(iso) || iso) + ' (' + iso + ')';
        row.append(label);
        for (const k of ['tls_rejected','unassigned_http','host_4xx','host_5xx']) {
          const field = document.createElement('td');
          field.textContent = display(k, values[k]);
          row.append(field);
        }
        rows.append(row);
      }
      countries.replaceChildren(rows);
      document.dispatchEvent(new CustomEvent('ysnp:sample', {detail:{...data,traffic:data?.angie}}));
    }
  }

  async function poll() {
    if (document.hidden || active || stopped) return;
    const controller = active = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    try {
      const result = await fetch('/monitoring/live', {cache:'no-store', credentials:'same-origin',
        signal:controller.signal, redirect:'error'});
      if ([401,403,404].includes(result.status)) {
        stopped = true;
        render(null, result.status === 404 ? 'Monitoring is off' : 'Access has expired');
      } else {
        if (!result.ok || !result.headers.get('Content-Type')?.startsWith('application/json')) throw new Error();
        render(await result.json());
      }
    } catch { render(null, 'Waiting for a current sample'); }
    finally {
      clearTimeout(timeout);
      active = null;
      if (!document.hidden && !stopped) timer = setTimeout(poll, 5000);
    }
  }
  document.addEventListener('visibilitychange', () => {
    clearTimeout(timer);
    if (document.hidden) active?.abort();
    else poll();
  });
  poll();
})();
