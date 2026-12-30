// The native select remains the only submitted value. The search text is
// local to the picker and never changes the selection until a user chooses.
(() => {
  'use strict';
  let serial = 0, current;
  const normalize = text => text.trim().toLocaleLowerCase().normalize('NFD').replace(/\p{M}/gu, '');
  const installed = new WeakMap();
  function enhance(select) {
    if (select.multiple) return;
    if (installed.has(select)) return installed.get(select)();
    const id = 'choice-list-' + ++serial;
    const label = select.labels?.[0];
    const title = select.getAttribute('aria-label') ||
      label?.querySelector('.form-label')?.textContent.trim() ||
      [...label?.childNodes || []].filter(node => node.nodeType === 3).map(n => n.textContent).join(' ').trim() ||
      select.name || 'Options';
    const box = document.createElement('span');
    box.className = 'select-search';
    const field = document.createElement('input');
    field.type = 'text';
    field.className = select.className + ' form-control choice-input';
    field.id = select.id ? select.id + '-search' : id + '-input';
    field.setAttribute('role','combobox');
    field.setAttribute('aria-label', title);
    field.setAttribute('aria-autocomplete','list');
    field.setAttribute('aria-expanded','false');
    field.setAttribute('aria-controls',id);
    field.autocomplete = 'off';
    field.autocapitalize = 'none';
    field.spellcheck = false;
    field.placeholder = 'Search…';
    field.enterKeyHint = 'done';
    const menu = document.createElement('span');
    menu.id = id;
    menu.className = 'choice-menu';
    menu.setAttribute('role','listbox');
    menu.setAttribute('aria-label',title);
    menu.hidden = true;
    if (menu.showPopover) menu.popover = 'manual';
    select.before(box);
    box.append(select, field, menu);
    if (label) label.htmlFor = field.id;
    select.classList.add('choice-source');
    select.tabIndex = -1;
    select.setAttribute('aria-hidden','true');
    let active = -1, rows = [];
    function sync() {
      field.disabled = select.disabled;
      box.hidden = select.hidden;
      field.setAttribute('aria-required', String(select.required));
      if (!menu.hidden && (select.disabled || select.hidden)) close();
      if (menu.hidden) {
        field.value = select.selectedOptions[0]?.label || '';
        field.title = field.value;
      }
    }
    function position() {
      if (menu.hidden) return;
      const rect = field.getBoundingClientRect();
      if (!rect.width || rect.bottom < 0 || rect.top > innerHeight) return close();
      const below = innerHeight - rect.bottom;
      const above = below < 180 && rect.top > below;
      menu.style.width = Math.min(innerWidth - 16, Math.max(rect.width, 185)) + 'px';
      menu.style.left = Math.max(8, Math.min(rect.left, innerWidth - menu.offsetWidth - 8)) + 'px';
      menu.style.maxHeight = Math.max(55, Math.min(318, (above ? rect.top : below) - 12)) + 'px';
      menu.style.top = above ? 'auto' : rect.bottom + 4 + 'px';
      menu.style.bottom = above ? innerHeight - rect.top + 4 + 'px' : 'auto';
    }
    function highlight(index) {
      rows[active]?.classList.remove('highlighted');
      active = index;
      const row = rows[index];
      if (!row) {
        field.removeAttribute('aria-activedescendant');
        return;
      }
      row.classList.add('highlighted');
      field.setAttribute('aria-activedescendant',row.id);
      if (row.offsetTop < menu.scrollTop) menu.scrollTop = row.offsetTop;
      else if (row.offsetTop + row.offsetHeight > menu.scrollTop + menu.clientHeight)
        menu.scrollTop = row.offsetTop + row.offsetHeight - menu.clientHeight;
    }
    function filter() {
      const term = normalize(field.value);
      let count = 0;
      const items = document.createDocumentFragment();
      rows = [];
      for (const option of select.options) {
        if (option.hidden || (term && !normalize(option.label).includes(term))) continue;
        const row = document.createElement('span');
        row.id = id + '-' + option.index;
        row.dataset.index = option.index;
        row.textContent = option.label || '—';
        row.setAttribute('role','option');
        row.setAttribute('aria-selected',String(option.selected));
        if (option.matches(':disabled')) row.setAttribute('aria-disabled','true');
        else rows.push(row);
        items.append(row);
        count++;
      }
      if (!count) {
        const empty = document.createElement('span');
        empty.setAttribute('role','status');
        empty.textContent = 'No matches';
        items.append(empty);
      }
      menu.replaceChildren(items);
      menu.scrollTop = 0;
      position();
      highlight(!rows.length ? -1 : term ? 0 : Math.max(0,rows.findIndex(r => r.getAttribute('aria-selected') === 'true')));
    }
    function close() {
      if (menu.hidden) return;
      if (menu.matches?.('[popover]') && menu.hidePopover) menu.hidePopover();
      menu.hidden = true;
      menu.replaceChildren();
      rows = [];
      field.setAttribute('aria-expanded','false');
      field.removeAttribute('aria-activedescendant');
      current = undefined;
      sync();
    }
    function open(typing = false) {
      if (field.disabled || !menu.hidden) return;
      current?.close();
      current = {close,position,box,menu};
      if (!typing) field.value = '';
      field.setAttribute('aria-expanded','true');
      menu.hidden = false;
      if (menu.showPopover) menu.showPopover();
      filter();
    }
    function choose(row) {
      if (!row || row.hasAttribute('aria-disabled')) return;
      const index = Number(row.dataset.index);
      const changed = select.selectedIndex !== index;
      select.selectedIndex = index;
      close();
      if (changed) {
        select.dispatchEvent(new Event('input',{bubbles:true}));
        select.dispatchEvent(new Event('change',{bubbles:true}));
      }
      sync();
      if (document.activeElement === field) field.select();
    }
    field.addEventListener('focus', () => field.select());
    field.addEventListener('click', () => open());
    field.addEventListener('blur', close);
    field.addEventListener('input', event => {
      event.stopPropagation();
      if (menu.hidden) open(true);
      else filter();
    });
    field.addEventListener('change', event => event.stopPropagation());
    field.addEventListener('keydown', event => {
      if (event.isComposing) return;
      const key = event.key;
      if (key === 'Escape' && !menu.hidden) {
        event.preventDefault();
        event.stopPropagation();
        close();
        field.select();
      } else if (key === 'Enter') {
        event.preventDefault();
        if (menu.hidden) open();
        else choose(rows[active]);
      } else if (key === 'ArrowDown' || key === 'ArrowUp') {
        event.preventDefault();
        if (menu.hidden) open();
        else if (rows.length) highlight((active + (key === 'ArrowDown' ? 1 : -1) + rows.length) % rows.length);
      }
    });
    menu.addEventListener('mousedown', event => event.preventDefault());
    menu.addEventListener('click', event => {
      event.preventDefault();
      event.stopPropagation();
      choose(event.target.closest('[role=option]'));
    });
    select.addEventListener('focus', () => field.focus());
    select.addEventListener('invalid', event => {
      event.preventDefault();
      field.setCustomValidity(select.validationMessage);
      field.reportValidity();
      field.setCustomValidity('');
    });
    for (const event of ['change','input','selection-updated']) select.addEventListener(event,sync);
    new MutationObserver(() => {
      sync();
      if (!menu.hidden) filter();
    }).observe(select,{childList:true,subtree:true,attributes:true,attributeFilter:['disabled','selected','hidden','required','label']});
    installed.set(select,sync);
    sync();
  }
  window.searchableSelect = enhance;
  document.querySelectorAll('select:not([multiple])').forEach(enhance);
  document.addEventListener('reset', e => queueMicrotask(() =>
    e.target.querySelectorAll('select:not([multiple])').forEach(enhance)));
  document.addEventListener('pointerdown', e => {
    if (current && !current.box.contains(e.target)) current.close();
  },true);
  document.addEventListener('scroll', e => {
    if (current && e.target !== current.menu) current.position();
  }, true);
  window.addEventListener('resize', () => current?.position());
  window.addEventListener('pagehide', () => current?.close());
})();
