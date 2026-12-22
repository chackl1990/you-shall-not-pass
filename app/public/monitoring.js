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
  const interval = 10000;
  let points = [];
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

  const resources = [...panel.querySelectorAll('[data-resource]')];
  function volume(bytes) {
    if (!valid(bytes)) return '—';
    const i = Math.min(4, Math.floor(Math.log(Math.max(1,bytes))/Math.log(1024)));
    return number.format(bytes / 1024**i) + ' ' + ['B','KiB','MiB','GiB','TiB'][i];
  }
  function updateEngine(nginx, system = {}, protocols = {}) {
    if (!engine) return;
    const available = nginx?.up === true && connectionNames.every(key => valid(nginx[key]));
    const flag = available ? 'true' : nginx?.up === false ? 'false' : 'unknown';
    if (engine.dataset.up !== flag || flag === 'unknown') {
      engine.dataset.up = flag;
      const label = available ? 'Nginx online' : flag === 'false' ? 'Nginx unavailable' : 'Nginx status unknown';
      if (engine.textContent !== label) engine.textContent = label;
    }
    for (const node of resources) {
      const key = node.dataset.resource;
      const stats = protocols[key];
      if (!available) node.textContent = '—';
      else if (stats) {
        node.textContent = stats.active + ' active · ↑ ' + volume(stats.upstream_bps) + '/s · ↓ ' + volume(stats.downstream_bps) + '/s';
        node.title = 'Opened ' + stats.opened_total + ' · Rejected ' + stats.rejected_total;
      } else {
        const cpu = system[key + '_cpu_percent'];
        const ram = key === 'container' ? system.container_memory_bytes : system[key + '_rss_bytes'];
        node.textContent = valid(ram) || valid(cpu) ?
          (valid(cpu) ? cpuNumber.format(cpu) + '% CPU' : '— CPU') + ' · ' + volume(ram) + (key === 'container' ? ' RAM' : ' RSS') : '—';
      }
      if (!available) node.removeAttribute('title');
    }
    for (const key of connectionNames) metric(key, available ? nginx[key] : null);
  }

  const hostRows = panel.querySelectorAll('[data-host-scope]');
  function updateHosts(hosts, seconds) {
    const label = panel.querySelector('#host-window');
    if (label) label.textContent = seconds ? 'Last ' + seconds + 's of sampled access events' : 'No current sample';
    for (const row of hostRows) {
      const sample = hosts?.[row.dataset.hostScope];
      for (const cell of row.querySelectorAll('[data-field]')) {
        const key = cell.dataset.field;
        const value = sample?.[key];
        const text = !valid(value) ? '—' : key === 'bytes' ? volume(value) : number.format(value);
        if (cell.textContent !== text) cell.textContent = text;
      }
    }
  }

  function clearTraffic(mode, message) {
    updateHosts();
    status(mode, message);
    for (const key of ['rate','bytes','latency','client','server']) metric(key, null);
    fields.unit.textContent = 'B/s';
    fields.client.classList.remove('has-count');
    fields.server.classList.remove('has-count');
    trend.removeAttribute('d');
    fill.removeAttribute('d');
    end.setAttribute('visibility', 'hidden');
    plot.setAttribute('aria-label', 'Request rate unavailable.');
    points = [];
  }

  function plotRate(at, rate) {
    if (points.length && at < points.at(-1).time) points = [];
    if (points.at(-1)?.time === at) points.pop();
    points.push({time: at, rate});
    points = points.filter(p => p.time >= at - 60);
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
    updateEngine(nginx, data.system, data.protocols);
    time.hidden = false;
    time.dateTime = new Date(stamp).toISOString();
    time.textContent = clock.format(stamp);
    time.title = 'Last sample';
    if (!traffic || !['requests_per_second','bytes_per_second','client_errors','server_errors','window_seconds']
        .every(key => valid(traffic[key])) || traffic.window_seconds <= 0 ||
        !(traffic.average_ms === null || valid(traffic.average_ms))) {
      clearTraffic('stale', 'Traffic unavailable · Retrying');
      return;
    }
    status('live', 'Live · 10s');
    updateHosts(data.hosts, traffic.window_seconds);
    metric('rate', traffic.requests_per_second);
    metric('window', traffic.window_seconds);
    metric('client', traffic.client_errors);
    metric('server', traffic.server_errors);
    fields.client.classList.toggle('has-count', traffic.client_errors > 0);
    fields.server.classList.toggle('has-count', traffic.server_errors > 0);
    metric('latency', traffic.average_ms);
    const units = ['B/s','KiB/s','MiB/s','GiB/s','TiB/s'];
    let bytes = traffic.bytes_per_second;
    let unit = 0;
    while (bytes >= 1024 && unit < units.length - 1) {
      bytes /= 1024;
      unit++;
    }
    metric('bytes', bytes);
    fields.unit.textContent = units[unit];
    plotRate(at, traffic.requests_per_second);
  }

  function signedOut() {
    stopped = true;
    clearTimeout(timer);
    points = [];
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
      if (!paused && !controller.signal.aborted) show(data, Date.parse(response.headers.get('date')));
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
