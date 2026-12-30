// Shared table ordering, filtering, local times and theme from app/public/gate.js.
// Keep form handlers separate. This console confirms changes with one-time codes.
(() => {
const recordOrder = new Intl.Collator('en', {numeric:true, sensitivity:'base'});

// Editors are separate documents. Carry the view through the editor, then
// consume it on return, keeping the outer list when editing a member.
const listViews = (() => {
  const key = 'gate-list-views';
  const parent = document.querySelector('#record-editor .btn-close')?.pathname;
  let views;
  try {
    views = JSON.parse(sessionStorage.getItem(key));
    if (!views?.[parent]) sessionStorage.removeItem(key);
  } catch { /* Navigation still works without browser storage. */ }
  function remember(table) {
    if (!table) return;
    const dialog = table.closest('#record-editor');
    const sort = table.querySelector('th[aria-sort]');
    const view = {
      column: sort.cellIndex, descending: sort.getAttribute('aria-sort') === 'descending',
      filter: table.closest('.card').querySelector('[data-filter]')?.value,
      left: table.parentElement.scrollLeft,
      top: (dialog ? dialog.scrollTop : window.scrollY) ? table.getBoundingClientRect().top : null
    };
    const next = views?.[parent] ? {[parent]:views[parent]} : {};
    next[table.dataset.list] = view;
    try { sessionStorage.setItem(key, JSON.stringify(next)); } catch {}
  }
  // Only confirmed row actions bubble past the confirmation handler.
  document.addEventListener('submit', event => remember(event.target.closest('table[data-list]')));
  document.addEventListener('click', event => {
    const row = event.target.closest('tr[data-edit]');
    if (!row || event.target.closest('button,form,input,select,label,summary') ||
        event.defaultPrevented || !window.getSelection().isCollapsed) return;
    const link = event.target.closest('a');
    if (link && (link.getAttribute('href') !== row.dataset.edit || event.ctrlKey || event.metaKey ||
                 event.altKey || event.shiftKey)) return;
    remember(row.closest('table[data-list]'));
    if (!link) location.assign(row.dataset.edit);
  });
  return views || {};
})();

// Move intact rows so filtering, dialogs and form state survive a sort.
for (const table of document.querySelectorAll('table[data-sort-by]')) {
  const body = table.tBodies[0];
  const headings = table.tHead.rows[0].cells;
  const view = listViews[table.dataset.list];
  let active = headings[view?.column] || headings[Number(table.dataset.sortBy)];
  let descending = view?.descending ?? table.hasAttribute('data-descending');
  function sortRows() {
    const column = active.cellIndex;
    const items = [];
    for (const row of body.rows) {
      if (row.hasAttribute('data-sort-fixed') || row.cells.length !== headings.length) continue;
      const cell = row.cells[column];
      const key = cell.dataset.sortValue ?? cell.firstElementChild?.dataset.time ?? cell.textContent.trim();
      items.push({row, key});
    }
    const ordered = [...items].sort((a,b) => recordOrder.compare(a.key, b.key) * (descending ? -1 : 1));
    if (ordered.some((item, index) => items[index] !== item)) {
      const fragment = document.createDocumentFragment();
      for (const item of ordered) fragment.append(item.row);
      body.append(fragment);
    }
    active.setAttribute('aria-sort', descending ? 'descending' : 'ascending');
  }
  for (const heading of headings) {
    const label = heading.textContent.trim();
    if (!label || heading.hasAttribute('data-no-sort')) continue;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'column-sort';
    button.title = 'Sort by ' + label;
    if (heading.querySelector('a')) button.setAttribute('aria-label', button.title);
    else button.append(...heading.childNodes);
    heading.append(button);
    button.addEventListener('click', () => {
      descending = active === heading && !descending;
      active.removeAttribute('aria-sort');
      active = heading;
      sortRows();
    });
  }
  table.addEventListener('rows-updated', event => {
    if (!event.detail || active.cellIndex >= event.detail.firstChanged) sortRows();
  });
  sortRows();
}

  const root = document.documentElement;
  const theme = document.querySelector('#theme');
  const pref = localStorage.getItem('nrg-mode');
  root.dataset.bsTheme = pref || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  theme?.addEventListener('click', () => {
    root.dataset.bsTheme = root.dataset.bsTheme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('nrg-mode', root.dataset.bsTheme);
  });
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  for (const elem of document.querySelectorAll('time[data-time]')) {
    const date = new Date(Number(elem.dataset.time)*1000);
    if (!isNaN(date)) {
      elem.dateTime = date.toISOString();
      elem.textContent = date.toLocaleString();
      elem.title = zone;
    }
  }
  document.querySelector('[data-back]')?.addEventListener('click', () => history.back());
  document.querySelector('[data-filter]')?.addEventListener('input', event => {
    const value = event.target.value.trim().toLowerCase();
    for (const row of document.querySelectorAll('[data-row]')) row.hidden = !row.textContent.toLowerCase().includes(value);
  });
  for (const table of document.querySelectorAll('table[data-list]')) {
    const view = listViews[table.dataset.list];
    if (!view) continue;
    const filter = table.closest('.card').querySelector('[data-filter]');
    if (filter && view.filter) {
      filter.value = view.filter;
      filter.dispatchEvent(new Event('input'));
    }
    // Measure against the table so the saved banner doesn't push rows down.
    table.parentElement.scrollLeft = view.left;
    if (view.top !== null) {
      const scroller = table.closest('#record-editor') || window;
      scroller.scrollBy({top:table.getBoundingClientRect().top - view.top, behavior:'instant'});
    }
  }
  const source = document.querySelector('#update-source');
  if (!source) return;
  const syncTag = () => {
    const custom = source.value === 'custom';
    document.querySelector('#release-tag').hidden = !custom;
    document.querySelector('#update-tag').required = custom;
  };
  source.addEventListener('change', syncTag);
  syncTag();
})();
