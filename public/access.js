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

  document.querySelectorAll('form[data-confirm-lock]').forEach(form => {
    form.addEventListener('submit', event => {
      const duration = form.querySelector('[data-duration]')
      const fields = form.elements
      if (duration) {
        const seconds = Number(duration.value)
        fields.expires_at.value = seconds ? Math.floor(Date.now() / 1000) + seconds : 0
      }
      const action = fields.type.selectedOptions[0].text
      const scope = fields.scope.value
      const warning = fields.type.value === 'hard' ? ' This may immediately block your own access.' : ''
      if (!window.confirm(action + ' for ' + fields.rule.value + ' (' + scope + ')?' + warning)) event.preventDefault()
    })
  })
  document.querySelectorAll('form[data-remove-lock]').forEach(form => {
    form.addEventListener('submit', event => {
      if (!window.confirm('Remove this rule for ' + form.dataset.removeLock + '?')) event.preventDefault()
    })
  })

  const refresh = document.querySelector('#auto-refresh')
  if (refresh) {
    document.addEventListener('input', event => {
      if (event.target !== refresh) refresh.checked = false
    })
    setInterval(() => {
      if (refresh.checked && !document.hidden && !document.activeElement?.closest('form')) location.reload()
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
