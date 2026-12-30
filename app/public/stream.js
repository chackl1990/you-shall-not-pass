(() => {
  const grant = document.querySelector('#grant');
  if (!grant) return;
  const csrf = grant.querySelector('[name=_csrf]').value;
  const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2,'0')).join('');
  const status = document.querySelector('#status');
  const windows = document.querySelector('#windows');
  const connections = document.querySelector('#connections');
  const pause = document.querySelector('#pause');
  const resume = document.querySelector('#resume');
  const controls = grant.querySelectorAll('.stream-controls button');
  const body = action => new URLSearchParams({_csrf:csrf,token,action});
  // One heartbeat also refreshes the table. Short grant timeouts need an
  // earlier pulse to leave time for network latency.
  const interval = Math.min(3000, Number(grant.dataset.timeout) * 300);
  let timer, closed = false, busy = false, pending = '';
  function show(data) {
    const entries = Object.entries(data.windows);
    const blocked = data.paused || entries.every(([, n]) => n === 0);
    const message = blocked ? 'New connections blocked' : 'Stream access active';
    if (status.textContent !== message) status.textContent = message;
    windows.textContent = entries.map(([protocol, remaining]) =>
      protocol.toUpperCase() + ' · ' + (remaining === null ? 'waiting for first connection' :
        remaining === 'unlimited' ? 'unrestricted' : remaining > 0 ? remaining + ' s remaining' : 'closed')
    ).join('   /   ');
    pause.hidden = blocked;
    if (resume) resume.hidden = !blocked;
    const flows = data.connections;
    if (!flows.length) {
      if (!connections.querySelector('[colspan]')) {
        connections.replaceChildren();
        const cell = connections.insertRow().insertCell();
        cell.colSpan = 3;
        cell.textContent = 'No active connections';
      }
      return;
    }
    if (connections.querySelector('[colspan]')) connections.replaceChildren();
    while (connections.rows.length > flows.length) connections.deleteRow(-1);
    flows.forEach((flow, index) => {
      const row = connections.rows[index] || connections.insertRow();
      const elapsed = flow.duration;
      const duration = [Math.floor(elapsed / 3600), Math.floor(elapsed / 60) % 60, elapsed % 60]
        .map(n => String(n).padStart(2,'0')).join(':');
      [flow.protocol.toUpperCase(), String(flow.port), duration].forEach((value, i) => {
        const cell = row.cells[i] || row.insertCell();
        if (cell.textContent !== value) cell.textContent = value;
      });
    });
  }
  function disable(value) {
    for (const button of controls) button.disabled = value;
  }
  function stop() {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    disable(true);
    status.textContent = 'Authorization ended. Reload to reconnect.';
    windows.textContent = '';
    connections.replaceChildren();
    navigator.sendBeacon('/_gate/stream',body('stop'));
  }
  async function send(action) {
    if (closed) return;
    if (action !== 'pulse') disable(true);
    // Keep an explicit click that arrived during a background pulse.
    if (busy) {
      if (action !== 'pulse') pending = action;
      return;
    }
    busy = true;
    clearTimeout(timer);
    const started = performance.now();
    const controller = new AbortController();
    const deadline = setTimeout(() => controller.abort(), Math.min(10000, Number(grant.dataset.timeout)*900));
    try {
      const result = await fetch('/_gate/stream',{method:'POST',body:body(action),redirect:'error',cache:'no-store',signal:controller.signal});
      if (!result.ok) throw Error();
      const data = await result.json();
      if (!data.active) throw Error();
      if (closed) return;
      show(data);
    } catch { stop(); }
    finally {
      clearTimeout(deadline);
      busy = false;
    }
    if (closed) return;
    if (pending) {
      const next = pending;
      pending = '';
      return send(next);
    }
    if (action !== 'pulse') disable(false);
    timer = setTimeout(() => send('pulse'), Math.max(100, interval - (performance.now() - started)));
  }
  for (const button of controls) button.addEventListener('click',() => send(button.id));
  window.addEventListener('pagehide',stop);
  grant.querySelector('form').addEventListener('submit',stop);
  send('start');
})();
