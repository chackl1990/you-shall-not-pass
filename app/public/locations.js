(() => {
  'use strict';
  const editor = document.querySelector('#custom-locations');
  if (!editor) return;
  const source = editor.querySelector('#f-locations');
  const template = editor.querySelector('#location-template');
  const modes = editor.querySelector('#location-modes');
  const visual = editor.querySelector('#location-visual');
  const rows = editor.querySelector('#location-rows');
  const empty = editor.querySelector('#location-empty');
  const add = editor.querySelector('#location-add');
  const issue = editor.querySelector('#location-issue');
  const hostType = document.getElementById('f-type');
  const policies = {
    inherit: 'Reuse host access, sign-in and exceptions.',
    blocked: 'Block access to this prefix. Review imported restrictions before unblocking.',
    none: 'Replace host sign-in and network rules. Visitors will not be prompted for a password.',
    basic: 'Replace host sign-in and network rules. Select one or more application user lists.'
  };
  const defaults = {
    allow_ids: [], deny_ids: [], user_list_ids: [], default_rule: 'allow',
    logic: 'and', conflict: 'deny', forward_auth: false
  };
  let locations = [];

  const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  const numberId = value => Number.isSafeInteger(value) && value > 0;
  const modeOf = route => !route.access ? 'inherit' : route.access.blocked ? 'blocked' : route.access.login;
  const mask = (element, hide) => { element.hidden = hide; };

  // Never rebuild a location from form fields. Only the property changed by
  // the user is updated, preserving imported metadata and unknown route keys.
  function compatible(route) {
    if (!object(route)) return false;
    for (const key of ['path', 'target', 'advanced']) {
      if (route[key] !== undefined && typeof route[key] !== 'string') return false;
    }
    if (!['http', 'https', undefined].includes(route.scheme)) return false;
    if (route.port !== undefined && !['number', 'string'].includes(typeof route.port)) return false;
    if ('filter_ids' in route && (!Array.isArray(route.filter_ids) || !route.filter_ids.every(numberId))) return false;
    const a = route.access;
    if (a == null) return !Number(route.npm_access_list_id) && !Number(route.access_list_id);
    if (!object(a)) return false;
    if (a.blocked === true) return Object.keys(a).length === 1;
    const accepted = ['login', ...Object.keys(defaults), 'api_acl_id', 'bypass_ids', 'otp_bypass_ids'];
    if (Object.keys(a).some(key => !accepted.includes(key))) return false;
    if (!['none', 'basic'].includes(a.login)) return false;
    for (const key of ['allow_ids', 'deny_ids', 'user_list_ids']) {
      if (key in a && (!Array.isArray(a[key]) || !a[key].every(numberId))) return false;
    }
    for (const key of ['bypass_ids', 'otp_bypass_ids']) {
      if (key in a && (!Array.isArray(a[key]) || a[key].length)) return false;
    }
    if (a.login === 'none' && a.user_list_ids?.length) return false;
    if ('api_acl_id' in a && !numberId(a.api_acl_id)) return false;
    if ('forward_auth' in a && typeof a.forward_auth !== 'boolean') return false;
    return ['allow', 'deny', undefined].includes(a.default_rule) &&
      ['allow', 'deny', undefined].includes(a.conflict) && ['and', 'or', undefined].includes(a.logic);
  }

  function read() {
    // Refuse to rewrite large numeric identifiers that JSON.parse would round.
    let unsafe = false;
    const parsed = JSON.parse(source.value, (_key, value) => {
      if (typeof value === 'number' && !Number.isSafeInteger(value)) unsafe = true;
      return value;
    });
    if (!Array.isArray(parsed)) throw new Error('Expected a location array.');
    return {parsed, supported: !unsafe && parsed.every(compatible)};
  }

  function displayIssue(message = '') {
    issue.textContent = message;
    mask(issue, !message);
  }

  function sync() {
    source.value = JSON.stringify(locations, null, 2);
    source.dispatchEvent(new Event('change'));
    mask(empty, locations.length > 0);
    displayIssue();
  }

  async function selectPolicy(route, mode) {
    const current = modeOf(route);
    if (current === mode) return true;
    if (current !== 'inherit' && !await askAction('Replace the current access policy for this location? Review the new rules before saving.')) return false;
    if (mode === 'inherit') {
      delete route.access;
      delete route.access_list_id;
      delete route.npm_access_list_id;
    } else if (mode === 'blocked') {
      route.access = {blocked: true};
    } else {
      const explicit = ['none', 'basic'].includes(current);
      const old = explicit ? route.access : {default_rule: mode === 'none' ? 'deny' : 'allow'};
      route.access = {...defaults, ...old, login: mode, logic: 'and', user_list_ids: [], forward_auth: false};
      delete route.access.api_acl_id;
    }
    return true;
  }

  function populate(row, route) {
    const policy = {...defaults, ...route.access};
    const mode = modeOf(route);
    row.querySelector('[data-loc=mode]').value = mode;
    row.querySelector('.loc-advice').textContent = policies[mode];
    mask(row.querySelector('.loc-override'), !['none', 'basic'].includes(mode));
    row.querySelectorAll('.loc-basic').forEach(el => mask(el, mode !== 'basic'));
    for (const input of row.querySelectorAll('[data-policy]')) {
      const value = policy[input.dataset.policy];
      if (input.multiple) {
        input.querySelectorAll('[data-unavailable]').forEach(option => option.remove());
        for (const id of value) {
          if (![...input.options].some(option => Number(option.value) === id)) {
            const missing = new Option('Missing list #' + id, String(id));
            missing.dataset.unavailable = 'true';
            input.add(missing);
          }
        }
        for (const option of input.options) option.selected = value.includes(Number(option.value));
        choiceList(input);
      } else if (input.type === 'radio') {
        input.checked = value === input.value;
      } else if (input.type === 'checkbox') {
        input.checked = value;
      } else {
        input.value = value;
      }
    }
    row.querySelectorAll('select:not([multiple])').forEach(input => input.dispatchEvent(new Event('selection-updated')));
  }

  function describe(row, route) {
    row.querySelector('.loc-title').textContent = route.path || 'New location';
    row.querySelector('.loc-target').textContent = route.target
      ? (route.scheme || 'http') + ' → ' + route.target + ' · port ' + (route.port || '—') : '';
    row.querySelector('.loc-state').textContent = row.querySelector('[data-loc=mode]').selectedOptions[0].text;
    mask(row.querySelector('.loc-public'), !(route.access?.login === 'basic' && route.access.logic === 'or' && (route.access.default_rule || 'allow') === 'allow'));
    const origin = row.querySelector('.loc-origin');
    const linked = route.access?.api_acl_id;
    const imported = route.npm_access_list_id || route.access_list_id;
    origin.textContent = linked ? 'Linked to API access list #' + linked + '. Editing access here detaches this location.' :
      imported ? 'Imported access list #' + imported + '. Check the selected policy before enabling the host.' : '';
    mask(origin, !origin.textContent);
  }

  let nextGroup = 0;
  function renderRow(route, expanded = false) {
    const group = 'location-' + nextGroup++ + '-';
    const row = template.content.firstElementChild.cloneNode(true);
    row.open = expanded;
    window.locationFilters?.(row.querySelector('.loc-filters'), route, sync);
    row.querySelector('.loc-directives').open = !!route.advanced;
    for (const input of row.querySelectorAll('[data-loc]')) {
      const key = input.dataset.loc;
      if (key !== 'mode') input.value = route[key] ?? (key === 'scheme' ? 'http' : '');
      input.addEventListener('input', async () => {
        if (key === 'mode') {
          if (!await selectPolicy(route, input.value)) {
            input.value = modeOf(route);
            input.dispatchEvent(new Event('selection-updated'));
            return;
          }
          populate(row, route);
        } else {
          route[key] = key === 'port' && /^\d{1,5}$/.test(input.value) ? Number(input.value) : input.value;
        }
        describe(row, route);
        sync();
      });
    }
    for (const input of row.querySelectorAll('[data-policy]')) {
      if (input.type === 'radio') input.name = group + input.dataset.policy;
      input.addEventListener('input', () => {
        const value = input.multiple ? [...input.selectedOptions].map(o => Number(o.value))
          : input.type === 'checkbox' ? input.checked : input.value;
        route.access[input.dataset.policy] = value;
        delete route.access.api_acl_id;
        describe(row, route);
        sync();
      });
    }
    row.querySelector('[data-location-remove]').addEventListener('click', async () => {
      if (!await askAction('Remove this location and its access rules? The next matching prefix will handle these requests.', 'Remove location', true)) return;
      locations.splice(locations.indexOf(route), 1);
      row.remove();
      sync();
    });
    populate(row, route);
    describe(row, route);
    rows.append(row);
    row.querySelectorAll('select:not([multiple])').forEach(window.searchableSelect);
    return row;
  }

  function show(mode) {
    displayIssue();
    if (mode === 'visual') {
      try {
        const {parsed, supported} = read();
        if (!supported) throw new Error('Unsupported location fields');
        locations = parsed;
        rows.replaceChildren();
        for (const route of locations) renderRow(route);
        mask(empty, locations.length > 0);
      } catch {
        mode = 'json';
        displayIssue('The editor cannot display this configuration safely. The original JSON is intact. Review it before saving.');
      }
    }
    mask(visual, mode !== 'visual');
    mask(add, mode !== 'visual');
    mask(source.parentElement, mode !== 'json');
    for (const button of modes.querySelectorAll('button')) {
      button.classList.toggle('active', button.dataset.mode === mode);
      button.setAttribute('aria-pressed', String(button.dataset.mode === mode));
    }
  }

  function validate(routes) {
    const seen = new Set();
    for (const [index, route] of routes.entries()) {
      if (!object(route) || typeof route.path !== 'string' ||
          !/^\/[a-zA-Z0-9._~+%/@=-]*$/.test(route.path) || route.path.includes('/../') ||
          /^\/(?:_gate|_nrg|\.well-known\/acme-challenge)(?:\/|$)/.test(route.path))
        return [index, 'Enter a valid, non-reserved prefix beginning with /.'];
      if (seen.has(route.path)) return [index, 'This prefix is already assigned.'];
      seen.add(route.path);
      if (typeof route.target !== 'string' || !route.target.trim() || /[\s;$]/.test(route.target))
        return [index, 'Enter a forward host or IP without a scheme.'];
      if (!/^\d{1,5}$/.test(String(route.port)) || Number(route.port) < 1 || Number(route.port) > 65535)
        return [index, 'Enter a port between 1 and 65535.'];
      if (route.access?.login === 'basic' && !route.access.user_list_ids?.length)
        return [index, 'Choose at least one application user list for Basic authentication.'];
    }
    return null;
  }

  add.addEventListener('click', () => {
    const route = {path:'', scheme:'http', target:'', port:80};
    locations.push(route);
    const row = renderRow(route, true);
    sync();
    row.querySelector('[data-loc=path]').focus();
  });
  modes.addEventListener('click', event => {
    if (event.target.dataset.mode) show(event.target.dataset.mode);
  });
  source.addEventListener('input', () => displayIssue());
  source.form.addEventListener('submit', event => {
    let problem;
    try {
      const {parsed} = read();
      problem = validate(parsed);
    } catch {
      problem = [null, 'Invalid JSON. Enter an array of locations, or [] for no locations.'];
    }
    if (!problem) return;
    event.preventDefault();
    const [index, message] = problem;
    const panel = editor.closest('.tab-pane');
    if (panel) document.querySelector('[data-bs-target="#' + CSS.escape(panel.id) + '"]')?.click();
    mask(editor, false);
    if (index !== null && !visual.hidden && rows.children[index]) rows.children[index].open = true;
    displayIssue((index === null ? '' : 'Location ' + (index + 1) + ' · ') + message);
    for (let node = editor.parentElement; node && node !== source.form; node = node.parentElement) {
      if (node.tagName === 'DETAILS') node.open = true;
    }
    issue.scrollIntoView({block:'center'});
  }, true);
  const visibility = () => mask(editor, hostType && hostType.value !== 'proxy' && source.value.trim() === '[]');
  hostType?.addEventListener('change', visibility);
  mask(modes, false);
  show('visual');
  visibility();
})();
