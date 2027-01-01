// Only the ordered IDs or the serialized rule array belong to the save form.
(() => {
  'use strict';
  const form = document.querySelector('form.resource-editor');
  const host = form?.querySelector('#filter-order');
  const rules = form?.querySelector('textarea[name=filter_rules]');
  if (!host && !rules) return;

  function add(parent, tag, css, text = '') {
    const node = document.createElement(tag);
    node.className = css;
    node.textContent = text;
    parent.append(node);
    return node;
  }
  function button(parent, text, click, label = text) {
    const el = add(parent, 'button', 'btn btn-sm btn-outline-secondary', text);
    el.type = 'button';
    el.setAttribute('aria-label', label);
    el.addEventListener('click', click);
    return el;
  }
  function controls(parent, list, i, update) {
    function move(step) {
      const [item] = list.splice(i, 1);
      if (step) list.splice(i + step, 0, item);
      update();
    }
    const box = add(parent, 'div', 'btn-list ms-auto');
    button(box, '↑', () => move(-1), 'Move up').disabled = i === 0;
    button(box, '↓', () => move(1), 'Move down').disabled = i + 1 === list.length;
    button(box, 'Remove', () => move(0));
  }
  function tester(parent, values) {
    const box = add(parent, 'div', 'mt-3 border-top pt-3');
    const label = add(box, 'label', 'd-block form-label', 'Test a normalized path without query or fragment');
    const path = add(label, 'input', 'form-control font-monospace mt-1');
    path.placeholder = '/images/example.php';
    path.maxLength = 2048;
    const result = add(box, 'div', 'my-2 text-break');
    result.setAttribute('role', 'status');
    result.dataset.pathResult = '';
    const test = button(box, 'Test path', async () => {
      test.disabled = true;
      result.textContent = 'Checking…';
      try {
        const input = JSON.stringify({...values(), path: path.value, filter_code: Number(form.elements.filter_code?.value || 403)});
        const body = new URLSearchParams({_csrf: form.elements._csrf.value, input});
        const response = await fetch('/filters/test', {method: 'POST', body, cache: 'no-store', redirect: 'error'});
        if (!response.ok) throw new Error();
        result.textContent = (await response.json()).result;
      } catch {
        result.textContent = 'Test failed. Check your session and input.';
      } finally {
        test.disabled = false;
      }
    });
    path.addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); test.click(); }
    });
    box.addEventListener('input', () => { result.textContent = ''; });
  }

  const clearResults = () => {
    for (const result of form.querySelectorAll('[data-path-result]')) result.textContent = '';
  };
  form.addEventListener('change', clearResults);

  if (host) {
    const sets = new Map(JSON.parse(host.dataset.sets).map(s => [s.id, s.name]));
    const assigned = [...host.querySelectorAll('input')].map(el => Number(el.value)).filter(Boolean);
    function order(box, ids, route, sync) {
      box.replaceChildren();
      const list = add(box, 'div', 'mb-2');
      const picker = add(box, 'div', 'd-flex gap-2 align-items-center');
      const select = add(picker, 'select', 'form-select');
      select.setAttribute('aria-label', 'Choose filter set');
      const plus = button(picker, 'Add set', () => {
        if (!select.value || ids.length >= 16) return;
        ids.push(Number(select.value));
        update();
      });
      function update() {
        draw();
        if (route) {
          if (ids.length) route.filter_ids = ids;
          else delete route.filter_ids;
          sync();
        } else {
          box.dispatchEvent(new Event('change', {bubbles: true}));
        }
      }
      function draw() {
        list.replaceChildren();
        const hidden = id => Object.assign(add(list, 'input', ''), {type: 'hidden', name: 'filter_ids', value: id});
        if (!route) hidden('');
        if (!ids.length) add(list, 'div', 'text-secondary', route ? 'Inherits the host order.' : 'No filter sets assigned.');
        ids.forEach((id, i) => {
          if (!route) hidden(id);
          const row = add(list, 'div', 'border rounded p-2 mb-1 d-flex align-items-center gap-2 flex-wrap');
          add(row, 'strong', 'text-break', (i + 1) + '. ' + (sets.get(id) || 'Missing set') + ' · #' + id);
          controls(row, ids, i, update);
        });
        select.replaceChildren();
        for (const [id, name] of sets) {
          if (!ids.includes(id)) select.add(new Option(name + ' · #' + id, id));
        }
        plus.disabled = select.disabled = !select.length || ids.length >= 16;
        picker.classList.toggle('d-none', plus.disabled);
        if (!sets.size) add(list, 'div', 'form-hint', 'An administrator can create sets under Request filters.');
      }
      draw();
      if (host.dataset.admin === 'true' && sets.size)
        tester(box, () => ({filter_ids: ids.length ? ids : assigned}));
    }
    order(host, assigned);
    window.locationFilters = (box, route, sync) => order(box, [...(route.filter_ids || [])], route, sync);
  }

  if (rules) {
    const items = JSON.parse(rules.value);
    const counts = JSON.parse(rules.dataset.hits) || {};
    const saved = new Map(items.map((item, index) => [item, counts[index + 1] || 0]));
    const container = form.querySelector('#filter-rules');
    const list = add(container, 'div', '');
    const plus = button(container, 'Add rule', () => {
      items.push({pattern: '', action: 'deny', case_sensitive: true});
      render();
      list.lastElementChild.querySelector('input').focus();
    });
    if (counts[0]) add(container, 'div', 'form-hint', 'Default deny · ' + counts[0] + ' hits');
    tester(container, () => ({filter_rules: items, filter_default: form.elements.filter_default.value}));
    const sync = () => { rules.value = JSON.stringify(items); };
    function render() {
      clearResults();
      list.replaceChildren();
      items.forEach((item, i) => {
        const card = add(list, 'div', 'border rounded p-3 mb-2');
        const head = add(card, 'div', 'd-flex gap-2 align-items-center flex-wrap mb-2');
        add(head, 'strong', '', 'Rule ' + (i + 1));
        if (saved.has(item)) add(head, 'span', 'text-secondary', saved.get(item) + ' hits');
        controls(head, items, i, render);
        const row = add(card, 'div', 'row g-2 align-items-end');
        const pattern = add(add(row, 'label', 'col-md-6 form-label', 'Path pattern'), 'input', 'form-control font-monospace mt-1');
        pattern.value = item.pattern;
        pattern.placeholder = '*.php';
        pattern.required = true;
        pattern.maxLength = 256;
        const action = add(add(row, 'label', 'col-md-3 form-label', 'Action'), 'select', 'form-select mt-1');
        action.setAttribute('aria-label','Action');
        for (const [value, label] of Object.entries({deny: 'Deny', allow: 'Allow', log: 'Log only', not_found: '404', drop: 'Drop (444)', redirect: 'Redirect (302)'}))
          action.add(new Option(label, value));
        action.value = item.action;
        const match = add(row, 'label', 'col-md-3 form-check mb-3');
        const sensitive = add(match, 'input', 'form-check-input');
        sensitive.type = 'checkbox';
        sensitive.checked = item.case_sensitive;
        add(match, 'span', 'form-check-label', 'Case sensitive');
        const line = add(card, 'label', 'form-label mt-2', 'Local path or HTTPS URL');
        const target = add(line, 'input', 'form-control mt-1');
        target.value = item.target || '';
        target.maxLength = 1024;
        function edit() {
          item.pattern = pattern.value;
          item.action = action.value;
          item.case_sensitive = sensitive.checked;
          line.hidden = item.action !== 'redirect';
          target.required = !line.hidden;
          if (line.hidden) delete item.target;
          else item.target = target.value;
          sync();
        }
        card.addEventListener('input', edit);
        card.addEventListener('change', edit);
        edit();
        window.searchableSelect?.(action);
      });
      plus.disabled = items.length >= 64;
      sync();
    }
    if (!items.length) items.push({pattern: '', action: 'deny', case_sensitive: true});
    render();
    rules.hidden = true;
  }
})();
