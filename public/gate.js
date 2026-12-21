(() => {
  if (document.getElementById("continue-to-host")) location.replace("/");
  const root = document.documentElement;
  const theme = document.querySelector('#theme');
  const pref = localStorage.getItem('nrg-mode');
  root.dataset.bsTheme = pref || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  theme?.addEventListener('click', () => {
    root.dataset.bsTheme = root.dataset.bsTheme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('nrg-mode', root.dataset.bsTheme);
  });
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const display = document.querySelector('#timezone');
  if (display && display.tagName !== 'INPUT') display.textContent = zone;
  const setup = document.querySelector('form[action="/_gate/setup"] input[name="timezone"]');
  if (setup && zone) setup.value = zone;
  for (const elem of document.querySelectorAll('time[data-time]')) {
    const date = new Date(Number(elem.dataset.time)*1000);
    if (!isNaN(date)) {
      elem.dateTime = date.toISOString();
      elem.textContent = date.toLocaleString();
      elem.title = zone;
    }
  }
  document.querySelector('[data-back]')?.addEventListener('click', () => history.back());
  document.addEventListener('click', event => {
    const button = event.target.closest('[data-confirm]');
    if (button && !confirm(button.dataset.confirm)) event.preventDefault();
  });
  document.querySelector('[data-filter]')?.addEventListener('input', event => {
    const value = event.target.value.trim().toLowerCase();
    for (const row of document.querySelectorAll('[data-row]')) row.hidden = !row.innerText.toLowerCase().includes(value);
  });
  const hostType = document.querySelector('#f-type');
  if (hostType?.querySelector('option[value="proxy"]')) {
    const filter = () => {
      for (const [type, keys] of Object.entries({proxy:['target','port','scheme','websockets','cache'],redirect:['redirect_url','redirect_code','preserve_path']})) {
        keys.forEach(key => { document.querySelector('[name="'+key+'"]')?.closest('.col-md-6')?.toggleAttribute('hidden',hostType.value !== type); });
      }
    };
    hostType.addEventListener('change',filter);
    filter();
  }
  const grant = document.querySelector('#grant');
  if (!grant) return;
  const csrf = grant.querySelector('[name=_csrf]').value;
  const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2,'0')).join('');
  const status = document.querySelector('#status');
  const body = action => new URLSearchParams({_csrf:csrf,token,action});
  let timer, closed = false;
  function stop() {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    navigator.sendBeacon('/_gate/stream',body('stop'));
    status.textContent = 'Authorization ended. Reload to reconnect.';
  }
  async function send(action) {
    try {
      const result = await fetch('/_gate/stream',{method:'POST',body:body(action),redirect:'error'});
      if (!result.ok || !(await result.json()).active) throw Error();
      if (closed) return;
      status.textContent = 'Stream access active';
      timer = setTimeout(()=>send('pulse'),Math.min(10000,Number(grant.dataset.timeout)*300));
    } catch { stop(); }
  }
  window.addEventListener('pagehide',stop);
  grant.querySelector('form').addEventListener('submit',stop);
  send('start');
})();
