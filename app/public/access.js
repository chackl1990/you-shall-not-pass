(() => {
  const editor = document.querySelector('#list-editor')
  if (editor) {
    const field = name => editor.elements.namedItem(name)
    const update = () => {
      const mode = field('type').value
      editor.querySelectorAll('[data-types]').forEach(section => {
        section.hidden = !section.dataset.types.split(' ').includes(mode)
        section.querySelectorAll('input,textarea,select').forEach(input => { input.disabled = section.hidden })
      })
      field('url').required = mode === 'feed'
    }
    field('type').addEventListener('change', update)
    document.querySelector('#feed-catalog').addEventListener('change', event => {
      const option = event.target.selectedOptions[0]
      if (!option.value) return
      field('url').value = option.value
      field('format').value = option.dataset.format
      field('column').value = option.dataset.column
      if (!field('name').value) field('name').value = option.text
    })
    update()
  }

  const filters = document.getElementById('log-filters')
  filters?.querySelector('select[name="scope"]').addEventListener('change', () => filters.requestSubmit())
  filters?.addEventListener('formdata', ({formData}) => {
    if (formData.get('search') === '') formData.delete('search')
  })

  const refresh = document.querySelector('#auto-refresh')
  if (refresh) {
    document.addEventListener('input', event => {
      if (event.target !== refresh) refresh.checked = false
    })
    setInterval(() => {
      if (refresh.checked && !document.querySelector('dialog[open]') && !document.hidden && !document.activeElement?.closest('form')) location.reload()
    }, 10000)
  }
})();

(() => {
  const card = document.getElementById('http-history')
  if (!card) return
  function formatHistory() {
    const days = card.querySelector('[data-axis]')?.dataset.unit === '7'
    const axisFormat = new Intl.DateTimeFormat(undefined, days
      ? { day: 'numeric', month: 'short', timeZone: 'UTC' }
      : { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
    const detailFormat = new Intl.DateTimeFormat(undefined, days
      ? { dateStyle: 'medium', timeZone: 'UTC' }
      : { dateStyle: 'medium', timeStyle: 'short' })
    card.querySelectorAll('[data-axis]').forEach(label => {
      label.textContent = axisFormat.format(Number(label.dataset.axis) * 1000)
    })
    card.querySelectorAll('[data-traffic]').forEach(bar => {
      const report = document.getElementById(bar.getAttribute('aria-controls'))
      if (!report) return
      const at = detailFormat.format(Number(bar.dataset.traffic) * 1000)
      const description = at + (days ? ' UTC' : '') + ' · ' + bar.dataset.report
      const details = [...bar.querySelectorAll('[data-detail]')].map(segment => {
        segment.title = description + ' · ' + segment.dataset.detail
        return segment.dataset.detail
      })
      const full = [description, ...details].join(' · ')
      bar.setAttribute('aria-label', full)
      bar.title = description
      const show = event => {
        report.textContent = event.target.dataset.detail ? event.target.title : full
      }
      bar.addEventListener('mouseover', show)
      bar.addEventListener('focus', show)
      bar.addEventListener('click', show)
    })
  }
  formatHistory()
  let pending
  card.addEventListener('click', async event => {
    const link = event.target.closest('a[data-period]')
    if (!link || event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
    event.preventDefault()
    pending?.abort()
    const controller = pending = new AbortController()
    card.setAttribute('aria-busy', 'true')
    try {
      const result = await fetch('/monitoring/history' + link.search, {
        signal: controller.signal, redirect: 'error', cache: 'no-store'
      })
      if (!result.ok) throw new Error()
      const html = await result.text()
      if (controller.signal.aborted || !card.isConnected) return
      const top = window.scrollY
      card.innerHTML = html
      formatHistory()
      history.replaceState(history.state, '', link.href)
      card.querySelector('[aria-current]')?.focus({preventScroll:true})
      window.scrollTo({top, behavior:'instant'})
    } catch {
      if (!controller.signal.aborted && card.isConnected) location.assign(link.href)
    } finally {
      if (pending === controller) card.removeAttribute('aria-busy')
    }
  })
})();

(() => {
  const follow = document.getElementById('log-follow');
  const box = follow && document.getElementById(follow.getAttribute('aria-controls'));
  if (!box) return;
  // The control still works for the current page if browser storage is blocked.
  try { follow.checked = localStorage.getItem('log-follow') !== 'off'; } catch {}
  const scroll = () => { if (follow.checked) box.scrollTop = box.scrollHeight; };
  follow.addEventListener('change', () => {
    try { localStorage.setItem('log-follow', follow.checked ? 'on' : 'off'); } catch {}
    scroll();
  });
  scroll();
  // The certificate log starts collapsed and refreshes only on request.
  box.closest('details')?.addEventListener('toggle', scroll);
  const reload = document.getElementById('certificate-log-refresh');
  if (reload) {
    try {
      const top = sessionStorage.getItem('certificate-log-top');
      sessionStorage.removeItem('certificate-log-top');
      if (!follow.checked && top !== null) box.scrollTop = Number(top);
    } catch {}
    reload.addEventListener('click', () => {
      if (!follow.checked) {
        try { sessionStorage.setItem('certificate-log-top', String(box.scrollTop)); } catch {}
      }
    });
    return;
  }
  const status = document.getElementById('log-status');
  const older = document.getElementById('log-older');
  let stopped = false;
  let cursor = older?.dataset.cursor || '';
  let historyStarted = false;
  older?.addEventListener('click', async () => {
    older.disabled = true;
    stopped = true;
    document.getElementById('log-live').hidden = false;
    const historyUrl = new URL(location.href);
    historyUrl.searchParams.set('format', 'history');
    historyUrl.searchParams.set('cursor', cursor);
    try {
      const result = await fetch(historyUrl, {redirect:'error', cache:'no-store'});
      if (!result.ok) throw new Error();
      const page = await result.json();
      if (page.lines.length) {
        if (!historyStarted && box.textContent === 'No matching records.') box.textContent = '';
        box.prepend(document.createTextNode(page.lines.join('')));
        box.scrollTop = 0;
        historyStarted = true;
      }
      cursor = page.cursor;
      older.hidden = !cursor;
      status.textContent = (page.day ? page.day + ' UTC · ' + page.lines.length + ' entries' : '')
        + (!cursor ? ' No older files.' : '');
    } catch {
      status.textContent = 'Could not load older entries. Retry or return to latest.';
    } finally {
      older.disabled = false;
    }
  });
  if (!box.dataset.interval) return;
  const url = new URL(location.href);
  url.searchParams.set('format', 'lines');
  url.searchParams.set('window', '1');
  const delay = Number(box.dataset.interval) * 1000;
  async function refresh() {
    try {
      if (stopped || document.hidden) return;
      const response = await fetch(url, {redirect:'error', cache:'no-store'});
      if (response.status === 204) {
        stopped = true;
        location.reload();
        return;
      }
      if (!response.ok) throw new Error();
      const page = await response.json();
      if (stopped) return;
      const lines = page.lines;
      cursor = page.cursor;
      const text = lines.length ? lines.map(([, line]) => line).join('') : 'No matching records.';
      if (box.textContent !== text) {
        const top = box.scrollTop;
        box.textContent = text;
        box.scrollTop = follow.checked ? box.scrollHeight : top;
      }
      status.textContent = lines.length + ' entries · Updated ' + new Date().toLocaleTimeString();
    } catch {
      status.textContent = 'Refresh failed. Retrying…';
    } finally {
      if (!stopped) setTimeout(refresh, delay);
    }
  }
  setTimeout(refresh, delay);
})();
