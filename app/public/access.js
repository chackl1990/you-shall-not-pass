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
  const report = document.getElementById('traffic-report')
  if (!report) return
  const days = document.querySelector('[data-axis]')?.dataset.unit === '7'
  const axisFormat = new Intl.DateTimeFormat(undefined, days
    ? { day: 'numeric', month: 'short', timeZone: 'UTC' }
    : { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
  const detailFormat = new Intl.DateTimeFormat(undefined, days
    ? { dateStyle: 'medium', timeZone: 'UTC' }
    : { dateStyle: 'medium', timeStyle: 'short' })
  document.querySelectorAll('[data-axis]').forEach(label => {
    label.textContent = axisFormat.format(Number(label.dataset.axis) * 1000)
  })
  document.querySelectorAll('[data-traffic]').forEach(bar => {
    const at = detailFormat.format(Number(bar.dataset.traffic) * 1000)
    const description = at + (days ? ' UTC' : '') + ' · ' + bar.dataset.report
    bar.setAttribute('aria-label', description)
    bar.title = description
    const show = () => { report.textContent = description }
    bar.addEventListener('mouseenter', show)
    bar.addEventListener('focus', show)
    bar.addEventListener('click', show)
  })
})();

(() => {
  const box = document.getElementById('log-text');
  if (!box) return;
  const follow = document.getElementById('log-follow');
  const status = document.getElementById('log-status');
  const url = new URL(location.href);
  url.searchParams.set('format', 'lines');
  const delay = Number(box.dataset.interval) * 1000;
  const fmt = new Intl.DateTimeFormat(undefined, {dateStyle:'short', timeStyle:'medium'});
  follow.checked = localStorage.getItem('log-follow') !== 'off';
  const scroll = () => { if (follow.checked) box.scrollTop = box.scrollHeight; };
  follow.addEventListener('change', () => {
    localStorage.setItem('log-follow', follow.checked ? 'on' : 'off');
    scroll();
  });
  scroll();
  async function refresh() {
    try {
      if (document.hidden) return;
      const response = await fetch(url, {redirect:'error', cache:'no-store'});
      if (!response.ok) throw new Error();
      const lines = await response.json();
      const text = lines.map(([at, msg]) => fmt.format(at * 1000) + '  ' + msg).join('\n') || 'No matching records.';
      if (box.textContent !== text) {
        const top = box.scrollTop;
        box.textContent = text;
        box.scrollTop = follow.checked ? box.scrollHeight : top;
      }
      status.textContent = lines.length + ' entries · Updated ' + new Date().toLocaleTimeString();
    } catch {
      status.textContent = 'Refresh failed. Retrying…';
    } finally {
      setTimeout(refresh, delay);
    }
  }
  setTimeout(refresh, delay);
})();
