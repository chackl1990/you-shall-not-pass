(() => {
  if (document.getElementById("continue-to-host")) location.replace("/");
  const field = document.querySelector('input[name="timezone"]');
  if (field) field.value = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  document.querySelector('[data-back]')?.addEventListener('click', () => history.back());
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
