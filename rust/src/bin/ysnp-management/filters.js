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
    if (host) {
      const info = add(label, 'span', 'field-info');
      info.dataset.help = 'tester';
      info.tabIndex = 0;
      info.setAttribute('role', 'button');
      info.setAttribute('aria-label', 'About the path test');
      path.before(info);
    }
    path.placeholder = '/images/example.php';
    path.maxLength = 2048;
    const result = add(box, 'div', 'my-2 text-break');
    result.setAttribute('role', 'status');
    result.dataset.pathResult = '';
    const test = button(box, 'Test path', async () => {
      const draft = values();
      if (!draft) return;
      test.disabled = true;
      result.textContent = 'Checking…';
      try {
        const input = JSON.stringify({...draft, path: path.value, filter_code: Number(form.elements.filter_code?.value || 403)});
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
        if (!sets.size) add(list, 'div', 'form-hint', 'An administrator can create sets under Filters.');
      }
      draw();
      if (host.dataset.admin === 'true' && sets.size)
        tester(box, () => ({filter_ids: ids.length ? ids : assigned}));
    }
    order(host, assigned);
    window.locationFilters = (box, route, sync) => order(box, [...(route.filter_ids || [])], route, sync);
  }

  if (rules) {
    // Actions that stop a request ignore letter case on the server.
    const blocks = action => ['deny', 'not_found', 'drop'].includes(action);
    const original = JSON.parse(rules.value);
    for (const rule of original) {
      if (blocks(rule.action)) rule.case_sensitive = false;
    }
    const counts = JSON.parse(rules.dataset.hits) || {};
    const container = form.querySelector('#filter-rules');
    const list = container.querySelector('#filter-rows');
    const plus = container.querySelector('#filter-add');
    const layouts = container.querySelectorAll('[data-layout]');
    const examples = container.querySelector('#filter-examples');
    const pair = examples.querySelector('#filter-php-example');
    const limit = 64;
    const deny = pattern => ({pattern, action: 'deny', case_sensitive: false});
    const sameOptions = (a, b) => a.action === b.action && a.case_sensitive === b.case_sensitive && a.target === b.target;
    let multiline = true;
    let groups = [];
    let items = [];

    // Group adjacent rules only. Combining separated rules would change which one wins.
    function append(rule) {
      const last = groups.at(-1);
      if (multiline && last?.pattern && sameOptions(last, rule)) {
        last.pattern += '\n' + rule.pattern;
      } else {
        groups.push({...rule});
      }
    }

    function sync() {
      clearResults();
      items = [];
      let error = '';
      groups.forEach((entry, i) => {
        const card = list.children[i];
        const input = card.querySelector('[data-pattern]');
        const paths = entry.pattern.split('\n').filter(line => line.trim());
        let message = '';
        if (!paths.length) message = 'Enter at least one path pattern.';
        else if (items.length + paths.length > limit) message = 'Use at most 64 rules per set.';
        else if (paths.some(path => path.length > 256 || /[^ -~]/.test(path)))
          message = 'Use up to 256 printable ASCII characters per pattern.';
        input.setCustomValidity(message);
        if (paths.length || entry.pattern) error ||= message;
        let hits = 0, unchanged = true;
        for (const pattern of paths) {
          const saved = original[items.length];
          unchanged &&= saved?.pattern === pattern && sameOptions(saved, entry);
          hits += counts[items.length + 1] || 0;
          items.push({...entry, pattern});
        }
        card.querySelector('[data-hits]').textContent = paths.length && unchanged ? hits + ' hits' : '';
      });
      const full = items.length >= limit;
      plus.disabled = full || groups.length >= limit;
      examples.querySelectorAll('[data-example]').forEach(el => { el.disabled = full; });
      pair.disabled = items.length + 2 > limit;
      container.querySelector('#filter-count').textContent = items.length + ' / ' + limit + ' rules';
      container.querySelector('#filter-feedback').textContent = error;
      rules.value = JSON.stringify(items);
    }

    function valid() {
      const bad = list.querySelector(':invalid');
      if (bad) bad.reportValidity();
      return !bad;
    }

    function render() {
      if (!groups.length) groups.push(deny(''));
      for (const layout of layouts)
        layout.setAttribute('aria-pressed', String((layout.dataset.layout === 'list') === multiline));
      container.querySelector('#filter-layout-help').textContent = multiline
        ? 'One path per line. Each list shares an action and case setting. Use Individual rules to edit one line separately.'
        : 'Move rules with the arrows. Text list groups neighboring rules with identical settings.';
      plus.textContent = multiline ? 'Add list' : 'Add rule';
      list.replaceChildren();
      groups.forEach((item, i) => {
        const card = add(list, 'div', 'border rounded p-3 mb-2');
        const head = add(card, 'div', 'd-flex gap-2 align-items-center flex-wrap mb-2');
        add(head, 'strong', '', (multiline ? 'List ' : 'Rule ') + (i + 1));
        add(head, 'span', 'text-secondary').dataset.hits = '';
        controls(head, groups, i, render);
        const label = add(card, 'label', 'd-block form-label', multiline ? 'Path patterns' : 'Path pattern');
        const pattern = add(label, multiline ? 'textarea' : 'input', 'form-control font-monospace mt-1');
        pattern.dataset.pattern = '';
        pattern.value = item.pattern;
        pattern.placeholder = multiline ? '*.php\n/admin/**' : '*.php';
        pattern.required = true;
        pattern.spellcheck = false;
        pattern.autocapitalize = 'off';
        if (multiline) pattern.rows = Math.min(10, Math.max(4, item.pattern.split('\n').length));
        const row = add(card, 'div', 'filter-options');
        const action = add(add(row, 'label', 'form-label', 'Action'), 'select', 'form-select mt-1');
        action.setAttribute('aria-label', 'Action');
        for (const [value, caption] of Object.entries({deny: 'Deny', allow: 'Allow', log: 'Log only', not_found: '404', drop: 'Drop (444)', redirect: 'Redirect (302)'}))
          action.add(new Option(caption, value));
        action.value = item.action;
        const match = add(row, 'label', 'form-check');
        const sensitive = add(match, 'input', 'form-check-input');
        sensitive.type = 'checkbox';
        sensitive.checked = item.case_sensitive;
        sensitive.disabled = blocks(item.action);
        add(match, 'span', 'form-check-label', 'Case sensitive');
        const line = add(card, 'label', 'form-label mt-2', 'Local path or HTTPS URL');
        const target = add(line, 'input', 'form-control mt-1');
        target.value = item.target || '';
        target.maxLength = 1024;
        target.required = item.action === 'redirect';
        line.hidden = !target.required;
        function edit() {
          item.pattern = pattern.value;
          // Keep Allow exceptions narrow when editing a former blocking rule.
          if (blocks(item.action) && action.value === 'allow') sensitive.checked = true;
          item.action = action.value;
          sensitive.disabled = blocks(item.action);
          if (sensitive.disabled) sensitive.checked = false;
          item.case_sensitive = sensitive.checked;
          line.hidden = item.action !== 'redirect';
          target.required = !line.hidden;
          if (line.hidden) delete item.target;
          else item.target = target.value;
          sync();
        }
        card.addEventListener('input', edit);
        card.addEventListener('change', edit);
        window.searchableSelect?.(action);
      });
      sync();
    }

    for (const layout of layouts) layout.addEventListener('click', () => {
      const next = layout.dataset.layout === 'list';
      if (multiline === next) return;
      if (items.length && !valid()) return;
      multiline = next;
      // Preserve a blank draft's settings when switching before the first path.
      if (items.length) {
        groups = [];
        items.forEach(append);
      }
      render();
    });
    plus.addEventListener('click', () => {
      if (!valid()) return;
      groups.push(deny(''));
      render();
      list.lastElementChild.querySelector('[data-pattern]').focus();
    });
    examples.addEventListener('click', event => {
      const sample = event.target.closest('button');
      if (!sample) return;
      const extra = sample === pair
        ? [{pattern: '/health.php', action: 'allow', case_sensitive: true}, deny('*.php')]
        : [deny(sample.dataset.example)];
      // Only replace an untouched placeholder. Keep every other draft in place.
      const last = groups.at(-1);
      if (!last.pattern.trim() && sameOptions(last, deny(''))) groups.pop();
      extra.forEach(append);
      render();
      examples.open = false;
      const field = list.lastElementChild.querySelector('[data-pattern]');
      field.focus();
      field.setSelectionRange(field.value.length, field.value.length);
    });
    if (counts[0]) add(container, 'div', 'form-hint', 'Default deny · ' + counts[0] + ' hits');
    tester(container, () => valid() && ({filter_rules: items, filter_default: form.elements.filter_default.value}));
    original.forEach(append);
    render();
  }
})();
