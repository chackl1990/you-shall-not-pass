(() => {
  const grant = document.querySelector('#grant');
  if (!grant) return;
  const csrf = grant.querySelector('[name=_csrf]').value;
  const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2,'0')).join('');
  const status = document.querySelector('#status');
  const windows = document.querySelector('#windows');
  const connections = document.querySelector('#connections');
  const renew = document.querySelector('#renew');
  const body = action => new URLSearchParams({_csrf:csrf,token,action});
  let timer, closed = false, busy = false;
  function show(data) {
    windows.textContent = Object.entries(data.windows || {}).map(([protocol, remaining]) =>
      protocol.toUpperCase() + ': ' + (remaining === null ? 'waiting for first flow' :
        remaining === 'unlimited' ? 'unrestricted' : remaining > 0 ? remaining + ' s to admit new flows' : 'closed to new flows')
    ).join(' · ');
    connections.replaceChildren();
    for (const flow of data.connections || []) {
      const row = connections.insertRow();
      const elapsed = flow.duration;
      const duration = [Math.floor(elapsed / 3600), Math.floor(elapsed / 60) % 60, elapsed % 60]
        .map(n => String(n).padStart(2,'0')).join(':');
      for (const value of [flow.protocol.toUpperCase(), flow.port, duration]) row.insertCell().textContent = value;
    }
    if (!connections.rows.length) {
      const cell = connections.insertRow().insertCell();
      cell.colSpan = 3;
      cell.textContent = 'No active connections';
    }
  }
  function stop() {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    navigator.sendBeacon('/_gate/stream',body('stop'));
    status.textContent = 'Authorization ended. Reload to reconnect.';
    show({});
    if (renew) renew.disabled = true;
  }
  async function send(action) {
    if (busy || closed) return;
    busy = true;
    clearTimeout(timer);
    if (renew) renew.disabled = true;
    try {
      const result = await fetch('/_gate/stream',{method:'POST',body:body(action),redirect:'error'});
      if (!result.ok) throw Error();
      const data = await result.json();
      if (!data.active) throw Error();
      if (closed) return;
      status.textContent = 'Stream access active';
      show(data);
      timer = setTimeout(()=>send('pulse'),Math.min(10000,Number(grant.dataset.timeout)*300));
    } catch { stop(); }
    finally {
      busy = false;
      if (renew && !closed) renew.disabled = false;
    }
  }
  if (renew) renew.addEventListener('click',()=>send('renew'));
  window.addEventListener('pagehide',stop);
  grant.querySelector('form').addEventListener('submit',stop);
  send('start');
})();
