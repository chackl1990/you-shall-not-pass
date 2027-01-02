(() => {
  const editor = document.querySelector('#list-editor')
  if (editor) {
    const field = name => editor.elements.namedItem(name)
    const byId = id => document.getElementById(id)
    const type = field('type')
    const values = byId('list-values')
    const draft = byId('entries')
    const add = byId('add-entries')
    const feedback = byId('entry-feedback')
    const search = byId('country-search')
    const filter = byId('entry-filter')
    const available = byId('country-options')
    const selected = byId('selected-entries')
    const split = text => [...new Set(text.split(/[\s,]+/).filter(Boolean))]
    const lists = {addresses:new Set(), country:new Set()}
    if (type.value === 'country') lists.country = new Set(split(values.value).map(code => code.toUpperCase()))
    if (type.value === 'addresses') lists.addresses = new Set(split(values.value))
    const fold = text => text.normalize('NFD').replace(/\p{M}/gu,'').toLowerCase()
    const codes = 'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW XK ZZ'.split(' ')
    const names = new Map()
    const aliases = new Map()
    function prepareCountries() {
      if (names.size) return
      const locales = [...new Set(['en', 'de', navigator.language])]
      const regions = locales.map(lang => new Intl.DisplayNames(lang, {type:'region'}))
      for (const code of new Set([...codes, ...lists.country])) {
        if (!/^[A-Z]{2}$/.test(code)) continue
        const labels = regions.map(region => region.of(code))
        names.set(code, labels[0]+' · '+code)
        aliases.set(code, fold(labels.join(' ')))
      }
      codes.sort((a,b) => names.get(a).localeCompare(names.get(b),'en'))
    }
    function row(box, value, action, callback) {
      const label = type.value === 'country' ? names.get(value) || value : value
      const button = document.createElement('button')
      button.type = 'button'
      button.className = 'entry-row'
      button.setAttribute('aria-label',action+' '+label)
      const title = document.createElement('span')
      title.textContent = label
      const control = document.createElement('span')
      control.textContent = action
      control.className = action === 'Add' ? 'text-primary' : 'text-danger'
      button.append(title,control)
      button.addEventListener('click',callback)
      box.append(button)
    }
    const selectAll = byId('country-all')
    const removeAll = byId('country-none')
    const invert = byId('country-invert')
    let matched = []
    function applyCountries(action) {
      if (type.value !== 'country') return
      for (const code of matched) {
        if (action === 'remove' || (action === 'invert' && lists.country.has(code))) lists.country.delete(code)
        else lists.country.add(code)
      }
      sync()
    }
    selectAll.addEventListener('click', () => applyCountries('add'))
    removeAll.addEventListener('click', () => applyCountries('remove'))
    invert.addEventListener('click', () => applyCountries('invert'))
    function render() {
      const country = type.value === 'country'
      const entries = lists[type.value]
      if (!entries) return
      if (country) prepareCountries()
      const matches = (entry, query) => fold(entry).includes(query) || (country && aliases.get(entry)?.includes(query))
      const query = fold((country ? search : filter).value.trim())
      if (country) {
        // Use the entire filtered set, including selected rows beyond the first page.
        matched = [...new Set([...codes, ...entries])].filter(code => matches(code, query))
        const options = matched.filter(code => !entries.has(code))
        const count = matched.length - options.length
        selectAll.disabled = !options.length
        removeAll.disabled = !count
        invert.disabled = !matched.length
        byId('country-scope').textContent = query
          ? 'Applies to '+matched.length+' matches · '+count+' selected'
          : 'All countries · '+matched.length
        const exact = options.indexOf(query.toUpperCase())
        if (exact > 0) options.unshift(...options.splice(exact,1))
        available.replaceChildren()
        for (const code of options) row(available,code,'Add',() => {
          entries.add(code)
          filter.value = ''
          sync()
          search.focus()
          search.select()
        })
        if (!options.length) available.textContent = 'No matching countries'
      }
      byId('entry-count').textContent = entries.size
      selected.replaceChildren()
      const iterator = entries.values()
      function more() {
        let count = 0
        for (const value of iterator) {
          if (query && !matches(value,query)) continue
          row(selected,value,'Remove',() => { entries.delete(value); sync() })
          if (++count === 100) {
            const next = document.createElement('button')
            next.type = 'button'
            next.className = 'btn btn-link'
            next.textContent = 'Show more'
            next.onclick = () => { next.remove(); more() }
            selected.append(next)
            break
          }
        }
      }
      more()
      if (!selected.childElementCount) selected.textContent = entries.size ? 'No matching entries' : 'No entries selected'
    }
    function sync() {
      values.value = [...(lists[type.value] || [])].join('\n')
      render()
    }
    for (const input of [filter,search]) {
      input.addEventListener('input',render)
      input.addEventListener('keydown',event => {
        if (event.key !== 'Enter') return
        event.preventDefault()
        if (input === search && (available.childElementCount === 1 ||
            (search.value.trim().length === 2 && available.firstElementChild?.firstChild.textContent.endsWith('· '+search.value.trim().toUpperCase())))) {
          available.firstElementChild.click()
        }
      })
    }
    const pending = () => draft.setCustomValidity(draft.value.trim() ? 'Add these entries or clear the field before saving.' : '')
    draft.addEventListener('input', () => { pending(); feedback.textContent = '' })
    draft.addEventListener('keydown',event => {
      if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); add.click() }
    })
    add.addEventListener('click',async () => {
      const text = draft.value
      const batch = split(text)
      if (!batch.length) return
      add.disabled = true
      try {
        const body = new URLSearchParams({_csrf:field('_csrf').value, entries:batch.join('\n')})
        const response = await fetch('/lists/check-entries',{method:'POST',body,redirect:'error',cache:'no-store'})
        if (!response.ok) throw new Error()
        const data = await response.json()
        if (draft.value !== text || type.value !== 'addresses') return
        if (!data.valid) {
          feedback.textContent = 'Invalid address or network: '+batch[data.invalid]
          draft.focus()
          return
        }
        const before = lists.addresses.size
        batch.forEach(value => lists.addresses.add(value))
        const added = lists.addresses.size - before
        feedback.textContent = added ? 'Added '+added+(added === 1 ? ' entry.' : ' entries.') : 'Already selected.'
        draft.value = ''
        pending()
        filter.value = ''
        sync()
        draft.focus()
      } catch {
        feedback.textContent = 'Cannot validate entries. Check your session and try again.'
      } finally { add.disabled = false }
    })
    const update = () => {
      const mode = field('type').value
      editor.querySelectorAll('[data-types]').forEach(section => {
        section.hidden = !section.dataset.types.split(' ').includes(mode)
        section.querySelectorAll('input,textarea,select').forEach(input => { input.disabled = section.hidden })
      })
      field('url').required = mode === 'feed'
      search.value = filter.value = ''
      sync()
    }
    field('type').addEventListener('change', update)
    document.querySelector('#feed-catalog').addEventListener('change', event => {
      const option = event.target.selectedOptions[0]
      if (!option.value) return
      field('type').value = 'feed'
      field('type').dispatchEvent(new Event('change', {bubbles:true}))
      field('url').value = option.value
      field('format').value = option.dataset.format
      field('column').value = option.dataset.column || ''
      field('format').dispatchEvent(new Event('change', {bubbles:true}))
      if (!field('name').value) field('name').value = option.text
    })
    update()
  }

  const filters = document.getElementById('log-filters')
  filters?.querySelector('select[name="scope"]')?.addEventListener('change', () => filters.requestSubmit())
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
  card.addEventListener('history-updated', formatHistory)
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
  // Every log opens at the latest entry, even after history restoration or
  // a late font/layout change. Pausing Follow affects only this view.
  let stopped = false;
  const scroll = () => {
    if (follow.checked && !stopped) box.scrollTop = box.scrollHeight;
  };
  const latest = () => requestAnimationFrame(scroll);
  follow.checked = true;
  follow.addEventListener('change', latest);
  window.addEventListener('pageshow', latest);
  document.fonts.ready.then(latest);
  new ResizeObserver(latest).observe(box);
  latest();
  const status = document.getElementById('log-status');
  const older = document.getElementById('log-older');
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
  let revision = box.dataset.revision || '';
  let timer;
  let fetching = false;
  function schedule(wait) {
    clearTimeout(timer);
    if (!document.hidden && !stopped && !fetching) timer = setTimeout(refresh, wait);
  }
  document.addEventListener('visibilitychange', () => schedule(0));
  async function refresh() {
    try {
      if (stopped || document.hidden) return;
      fetching = true;
      if (revision) {
        url.searchParams.set('revision', revision);
        url.searchParams.set('cursor', cursor);
      } else {
        url.searchParams.delete('revision');
        url.searchParams.delete('cursor');
      }
      const response = await fetch(url, {redirect:'error', cache:'no-store'});
      if (response.status === 204) {
        stopped = true;
        location.reload();
        return;
      }
      if (!response.ok) throw new Error();
      const page = await response.json();
      if (stopped) return;
      if (page.unchanged) return;
      revision = page.revision || '';
      const lines = page.lines;
      cursor = page.cursor;
      const text = lines.length ? lines.map(([, line]) => line).join('') : 'No matching records.';
      if (box.textContent !== text) {
        const top = box.scrollTop;
        box.textContent = text;
        if (follow.checked) latest();
        else box.scrollTop = top;
      }
      status.textContent = lines.length + ' entries · Updated ' + new Date().toLocaleTimeString();
    } catch {
      revision = '';
      if (!stopped) status.textContent = 'Refresh failed. Retrying…';
    } finally {
      fetching = false;
      schedule(delay);
    }
  }
  schedule(delay);
})();
