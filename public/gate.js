(() => {

  document.querySelector('#acme-enabled')?.addEventListener('change', event => {
    event.target.form.requestSubmit();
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
    for (const row of document.querySelectorAll('[data-row]')) row.hidden = !row.textContent.toLowerCase().includes(value);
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
  showFields('#f-type', {ldap_host:['ldap'], ldap_port:['ldap'], ldap_dn:['ldap']});
  showFields('#f-default_site', {default_redirect_url:['redirect'], default_html:['html']});
  showFields('#f-login', {
    user_list_ids:['basic','gui','gui_totp'],
    otp_bypass_ids:['gui','gui_totp','totp'],
    new_key:['totp']
  });
})();
