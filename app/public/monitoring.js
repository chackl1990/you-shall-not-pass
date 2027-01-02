(() => {
  'use strict';
  const panel = document.querySelector('#monitoring');
  if (!panel) return;

  const fields = Object.fromEntries([...panel.querySelectorAll('[data-metric]')].map(el => [el.dataset.metric, el]));
  const state = panel.querySelector('#monitor-state');
  const time = panel.querySelector('#monitor-time');
  const engine = panel.querySelector('#monitor-nginx');
  const plot = panel.querySelector('#monitor-plot');
  const trend = panel.querySelector('#monitor-trend');
  const fill = panel.querySelector('#monitor-fill');
  const end = panel.querySelector('#monitor-end');
  const number = new Intl.NumberFormat(undefined, {maximumFractionDigits: 2});
  const cpuNumber = new Intl.NumberFormat(undefined, {minimumFractionDigits: 2, maximumFractionDigits: 2});
  const compact = new Intl.NumberFormat(undefined, {notation: 'compact', maximumFractionDigits: 1});
  const clock = new Intl.DateTimeFormat(undefined, {timeStyle: 'medium'});
  const connectionNames = ['active', 'reading', 'writing', 'waiting'];
  const interval = 3000;
  const requests = {points: [], trend, fill, end};
  let timer;
  let pending;
  let stopped = false;
  let paused = document.hidden;
  let lastAt;
  let lastFresh;

  function status(mode, message) {
    panel.dataset.state = mode;
    if (state.textContent !== message) state.textContent = message;
  }

  function metric(name, value) {
    fields[name].textContent = value == null ? '—' :
      (value >= 10000 ? compact.format(value) : number.format(value));
  }

  function valid(value) {
    return Number.isFinite(value) && value >= 0;
  }

  const resources = panel.querySelectorAll('.monitor-resources [data-resource]');
  const histories = [...panel.querySelectorAll('.resource-chart')].map(node => ({
    ...node.dataset, points: [], current: node.querySelector('strong'), peak: node.querySelector('small'),
    plot: node.querySelector('svg'), trend: node.querySelector('.trend'),
    fill: node.querySelector('.area'), end: node.querySelector('circle')
  }));
  const relay = panel.querySelector('[data-relay]');
  function updateResources(at, system, protocols) {
    if (relay) relay.hidden = !valid(system?.rust_relay_rss_bytes);
    for (const chart of histories) {
      const stats = protocols?.[chart.protocol];
      const total = stats?.[chart.series];
      let value = system?.[chart.series];
      if (chart.protocol && valid(total)) {
        // Use the entire interval between visible samples, including short bursts.
        if (at === chart.at) continue;
        const elapsed = at - chart.at;
        if (total < chart.total) chart.points.length = 0;
        value = elapsed > 0 && elapsed <= 15 && total >= chart.total
          ? (total - chart.total) / elapsed : stats[chart.kind + '_bps'] ?? 0;
        chart.at = at;
        chart.total = total;
      }
      if (!valid(value)) {
        chart.points.length = 0;
        chart.at = chart.total = undefined;
        chart.current.textContent = '— ' + chart.unit;
        chart.peak.textContent = 'Peak —';
        chart.plot.setAttribute('aria-label', chart.label + ' unavailable');
        chart.trend.removeAttribute('d');
        chart.fill.removeAttribute('d');
        chart.end.setAttribute('visibility', 'hidden');
        continue;
      }
      const format = chart.kind === 'cpu' ? n => cpuNumber.format(n) + '%' :
        chart.protocol ? n => volume(n) + '/s' : volume;
      const peak = drawHistory(chart, at, value);
      chart.current.textContent = format(value) + ' ' + chart.unit;
      chart.peak.textContent = chart.protocol ? 'Total ' + volume(total) : 'Peak ' + format(peak);
      chart.plot.setAttribute('aria-label', chart.label + ' over the last minute. Current ' +
        format(value) + ', peak ' + format(peak) + '.');
    }
  }
  function volume(bytes) {
    if (!valid(bytes)) return '—';
    const i = Math.min(4, Math.floor(Math.log(Math.max(1,bytes))/Math.log(1024)));
    return number.format(bytes / 1024**i) + ' ' + ['B','KiB','MiB','GiB','TiB'][i];
  }
  const countryPanel = panel.querySelector('#country-events');
  const countryNames = new Map([['ZZ', 'Unknown or private']]);
  let countries, displayed, regions;
  function countryName(code) {
    if (countryNames.has(code)) return countryNames.get(code);
    if (!/^[A-Z]{2}$/.test(code) || !Intl.DisplayNames) return code;
    regions ||= new Intl.DisplayNames('en', {type: 'region', fallback: 'none'});
    const name = regions.of(code) || code;
    countryNames.set(code, name);
    return name;
  }
  function showCountries() {
    if (!countryPanel?.open) return;
    const rows = Object.entries(countries || {});
    const key = countries ? JSON.stringify(rows) : 'unavailable';
    if (displayed === key) return;
    displayed = key;
    const body = countryPanel.querySelector('tbody');
    body.replaceChildren();
    if (!rows.length) {
      const cell = body.insertRow().insertCell();
      cell.colSpan = 6;
      cell.className = 'text-center text-secondary';
      cell.textContent = countries ? 'No events recorded' : 'No current sample';
    }
    for (const [code, counts] of rows) {
      const row = body.insertRow();
      const label = row.insertCell();
      label.className = 'text-start';
      label.textContent = countryName(code);
      label.title = code;
      for (const field of ['tls_rejected', 'unassigned_http', 'host_2xx', 'host_4xx', 'host_5xx']) {
        const cell = row.insertCell();
        cell.dataset.sortValue = counts[field];
        cell.textContent = number.format(counts[field]);
      }
    }
    body.closest('table').dispatchEvent(new Event('rows-updated'));
  }
  countryPanel?.addEventListener('toggle', showCountries);

  const nativeFields = panel.querySelectorAll('[data-native]');
  function updateEngine(nginx, system = {}, protocols = {}, rejected, breakdown, at, native) {
    for (const field of nativeFields) {
      const value = native?.[field.dataset.native];
      field.textContent = nginx?.up && valid(value) ? number.format(value) : '—';
    }
    if (!engine) return;
    countries = breakdown;
    showCountries();
    if (fields['tls-rejected']) metric('tls-rejected', valid(rejected) ? rejected : null);
    const available = nginx?.up === true && connectionNames.every(key => valid(nginx[key]));
    const flag = available ? 'true' : nginx?.up === false ? 'false' : 'unknown';
    if (engine.dataset.up !== flag || flag === 'unknown') {
      engine.dataset.up = flag;
      const label = available ? 'Angie online' : flag === 'false' ? 'Angie unavailable' : 'Angie status unknown';
      if (engine.textContent !== label) engine.textContent = label;
    }
    updateResources(at, available ? system : null, available ? protocols : null);
    for (const node of resources) {
      const key = node.dataset.resource;
      const stats = protocols[key];
      if (available && stats) {
        node.textContent = stats.active + ' active';
        node.title = 'Opened ' + stats.opened_total + ' · Rejected ' + stats.rejected_total;
      } else {
        node.textContent = '—';
        node.removeAttribute('title');
      }
    }
    for (const key of connectionNames) metric(key, available ? nginx[key] : null);
  }

  // The host table is fixed until navigation. Keep cell references when
  // rows move during a sort and skip formatting unchanged counters.
  const readHostRows = () => [...panel.querySelectorAll('[data-host-scope]')].map(row => ({
    scope: row.dataset.hostScope, cells: row.querySelectorAll('[data-field]')
  }));
  let hostRows = readHostRows();
  const hostTable = panel.querySelector('#dashboard-hosts table');
  const hostWindow = panel.querySelector('#host-window');
  function updateHosts(hosts, seconds) {
    if (hostWindow) hostWindow.textContent = seconds ? 'Last ' + seconds + 's of sampled access events' : 'No current sample';
    let changed = false;
    for (const {scope, cells} of hostRows) {
      const sample = hosts?.[scope];
      for (const cell of cells) {
        const key = cell.dataset.field;
        const value = sample?.[key];
        const raw = valid(value) ? String(value) : '';
        if (cell.dataset.sortValue === raw) continue;
        cell.textContent = raw === '' ? '—' : key === 'received' || key === 'bytes' ? volume(value) : number.format(value);
        cell.dataset.sortValue = raw;
        changed = true;
      }
    }
    if (changed) hostTable?.dispatchEvent(new CustomEvent('rows-updated', {detail:{firstChanged:2}}));
  }

  const counters = document.getElementById('overview-counts');
  const services = document.getElementById('overview-services');
  const alerts = document.getElementById('overview-alerts');
  const chart = document.getElementById('http-history');

  // Keep the live graphs, current sort and selected history period in place.
  // The three-second response contains counts and opaque revision IDs. Only
  // request server-rendered rows or charts after their source data changes.
  async function refreshOverview(data, signal) {
    if (!counters) return;
    for (const cell of counters.querySelectorAll('[data-count]')) {
      const value = data.counts?.[cell.dataset.count];
      if (valid(value) && cell.textContent !== String(value)) cell.textContent = String(value);
    }
    const changeRows = services && data.revision && counters.dataset.revision !== data.revision;
    const changeHistory = chart && data.history_revision && counters.dataset.history !== data.history_revision;
    const noticeId = alerts?.querySelector('[data-http-notice]')?.dataset.httpNotice || null;
    const changeNotice = alerts && 'http_notice_id' in data && data.http_notice_id !== noticeId;
    if (!changeRows && !changeHistory && !changeNotice) return;
    const period = () => new URLSearchParams(location.search).get('period') === 'week' ? 'week' : 'day';
    const selected = period();
    const historyOnly = !changeRows && !changeNotice;
    const path = historyOnly ? '/monitoring/history' : '/';
    const response = await fetch(path + '?period=' + selected, {
      mode:'same-origin', credentials:'same-origin', cache:'no-store', redirect:'error', signal
    });
    if (!response.ok || !response.headers.get('content-type')?.includes('text/html')) return;
    const page = document.createElement('template');
    page.innerHTML = await response.text();
    if (paused || signal.aborted || stopped) return;
    const next = id => page.content.getElementById(id);
    if (changeNotice && next('overview-alerts')) {
      alerts.replaceChildren(...next('overview-alerts').childNodes);
    }
    if (changeRows && next('overview-services') && next('dashboard-hosts') && hostTable) {
      services.replaceChildren(...next('overview-services').childNodes);
      for (const time of services.querySelectorAll('time[data-time]')) {
        const date = new Date(Number(time.dataset.time) * 1000);
        if (!isNaN(date)) {
          time.dateTime = date.toISOString();
          time.textContent = date.toLocaleString();
          time.title = Intl.DateTimeFormat().resolvedOptions().timeZone;
        }
      }
      hostTable.tBodies[0].replaceChildren(...next('dashboard-hosts').querySelector('tbody').rows);
      hostTable.closest('#overview-host-traffic').hidden = !hostTable.tBodies[0].rows.length;
      hostRows = readHostRows();
      updateHosts(data.hosts, data.traffic?.window_seconds);
      hostTable.dispatchEvent(new CustomEvent('rows-updated'));
      counters.dataset.revision = data.revision;
    }
    if (changeHistory && !chart.hasAttribute('aria-busy') && period() === selected) {
      const source = historyOnly ? page.content : next('http-history');
      if (source?.querySelector('#usage-heading')) {
        chart.replaceChildren(...source.childNodes);
        chart.dispatchEvent(new Event('history-updated'));
        counters.dataset.history = data.history_revision;
      }
    }
  }

  function clearTraffic(mode, message) {
    updateHosts();
    status(mode, message);
    for (const key of ['rate','received','bytes','latency','client','server']) metric(key, null);
    fields['received-unit'].textContent = fields.unit.textContent = 'B/s';
    fields.client.classList.remove('has-count');
    fields.server.classList.remove('has-count');
    trend.removeAttribute('d');
    fill.removeAttribute('d');
    end.setAttribute('visibility', 'hidden');
    plot.setAttribute('aria-label', 'Request rate unavailable.');
    requests.points.length = 0;
  }

  function drawHistory({points, trend, fill, end}, at, rate) {
    if (points.length && at < points.at(-1).time) points.length = 0;
    if (points.at(-1)?.time === at) points.pop();
    points.push({time: at, rate});
    while (points[0].time < at - 60) points.shift();
    const peak = Math.max(...points.map(p => p.rate));
    let line = '', area = '', previous;
    for (const point of points) {
      const x = (297 - (at - point.time) * 4.9).toFixed(1);
      const y = (45 - 40 * point.rate / (peak || 1)).toFixed(1);
      // A missed interval must not appear as continuous traffic.
      const gap = !previous || point.time - previous.time > 15;
      line += (gap ? 'M' : 'L') + x + ' ' + y;
      if (gap) {
        if (previous) area += 'L' + previous.x + ' 45Z';
        area += 'M' + x + ' 45';
      }
      area += 'L' + x + ' ' + y;
      previous = {time: point.time, x, y};
    }
    trend.setAttribute('d', line);
    fill.setAttribute('d', area + 'L297 45Z');
    end.setAttribute('cy', previous.y);
    end.setAttribute('visibility', 'visible');
    return peak;
  }

  function plotRate(at, rate) {
    const peak = drawHistory(requests, at, rate);
    plot.setAttribute('aria-label', 'Requests per second over the last minute. Current ' +
      number.format(rate) + ', peak ' + number.format(peak) + '.');
  }

  function show(data, serverDate) {
    const {at, nginx, traffic} = data;
    const dot = document.getElementById('restart-dot');
    if (dot && typeof data.restart_required === 'boolean') dot.hidden = !data.restart_required;
    const now = Number.isFinite(serverDate) ? serverDate : Date.now();
    const stamp = at * 1000;
    if (!valid(at) || Math.abs(now - stamp) > 15000 ||
        (lastAt === at && performance.now() - lastFresh > 10000)) {
      updateEngine(null);
      clearTraffic('stale', 'Stale data · Retrying');
      return;
    }
    if (lastAt !== at) lastFresh = performance.now();
    lastAt = at;
    updateEngine(nginx, data.system, data.protocols, data.tls_handshakes_rejected, data.countries, at, data.angie);
    time.hidden = false;
    time.dateTime = new Date(stamp).toISOString();
    time.textContent = clock.format(stamp);
    time.title = 'Last sample';
    if (!traffic || !['requests_per_second','received_per_second','bytes_per_second','client_errors','server_errors','window_seconds']
        .every(key => valid(traffic[key])) || traffic.window_seconds <= 0 ||
        !(traffic.average_ms === null || valid(traffic.average_ms))) {
      clearTraffic('stale', 'Traffic unavailable · Retrying');
      return;
    }
    status('live', 'Live · ' + interval / 1000 + 's');
    updateHosts(data.hosts, traffic.window_seconds);
    metric('rate', traffic.requests_per_second);
    metric('window', traffic.window_seconds);
    metric('client', traffic.client_errors);
    metric('server', traffic.server_errors);
    fields.client.classList.toggle('has-count', traffic.client_errors > 0);
    fields.server.classList.toggle('has-count', traffic.server_errors > 0);
    metric('latency', traffic.average_ms);
    const units = ['B/s','KiB/s','MiB/s','GiB/s','TiB/s'];
    for (const key of ['received', 'bytes']) {
      let bytes = traffic[key + '_per_second'];
      let unit = 0;
      while (bytes >= 1024 && unit < units.length - 1) {
        bytes /= 1024;
        unit++;
      }
      metric(key, bytes);
      fields[key === 'bytes' ? 'unit' : 'received-unit'].textContent = units[unit];
    }
    plotRate(at, traffic.requests_per_second);
  }

  function signedOut() {
    stopped = true;
    clearTimeout(timer);
    requests.points.length = 0;
    // A cached private dashboard must not remain visible after revocation.
    document.title = 'Sign in';
    const page = document.createElement('main');
    page.className = 'container-tight py-5';
    const notice = document.createElement('p');
    notice.setAttribute('role', 'alert');
    notice.textContent = 'Dashboard access ended. Sign in again to continue.';
    const link = document.createElement('a');
    link.className = 'btn btn-primary';
    link.href = '/login';
    link.textContent = 'Sign in';
    page.append(notice, link);
    document.body.replaceChildren(page);
    link.focus();
  }

  async function poll() {
    if (pending || stopped || paused) return;
    const started = performance.now();
    const controller = new AbortController();
    pending = controller;
    const limit = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch('/monitoring/live', {
        headers: {Accept:'application/json'}, mode:'same-origin', credentials:'same-origin',
        cache:'no-store', redirect:'manual', signal:controller.signal
      });
      if (response.type === 'opaqueredirect' || response.status === 401 || response.status === 403) {
        signedOut();
        return;
      }
      if (response.status === 404) {
        stopped = true;
        panel.remove();
        document.getElementById('usage-heading')?.closest('section')?.remove();
        // A proxy can also return 404. Avoid a reload loop in that case.
        if (!history.state?.monitoringReloaded) {
          history.replaceState({...history.state, monitoringReloaded:true}, '');
          location.reload();
        }
        return;
      }
      if (!response.ok || !response.headers.get('content-type')?.includes('application/json')) throw new Error();
      const data = await response.json();
      if (history.state?.monitoringReloaded) history.replaceState({...history.state, monitoringReloaded:false}, '');
      if (!paused && !controller.signal.aborted) {
        show(data, Date.parse(response.headers.get('date')));
        try { await refreshOverview(data, controller.signal); }
        catch { /* Retry changed sections on the next sample. */ }
      }
    } catch {
      if (!paused) {
        updateEngine(null);
        clearTraffic('unavailable', 'Unavailable · Retrying');
      }
    } finally {
      clearTimeout(limit);
      pending = null;
      if (!paused && !stopped) {
        const wait = controller.signal.aborted ? interval : Math.max(0, interval - (performance.now() - started));
        timer = setTimeout(poll, wait);
      }
    }
  }

  function visibility(hidden) {
    if (stopped || paused === hidden) return;
    paused = hidden;
    clearTimeout(timer);
    if (paused) {
      pending?.abort();
      clearTraffic('paused', 'Paused');
      updateEngine(null);
    } else {
      status('starting', 'Connecting');
      poll();
    }
  }

  document.addEventListener('visibilitychange', () => visibility(document.hidden));
  window.addEventListener('pagehide', () => visibility(true));
  window.addEventListener('pageshow', () => visibility(document.hidden));
  if (paused) clearTraffic('paused', 'Paused');
  else poll();
})();
