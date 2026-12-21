(() => {
  const form = document.getElementById('new-cert');
  if (!form) return;
  const input = id => document.getElementById(id);
  const apiFields = form.querySelectorAll('[data-credential]');

  function refresh() {
    const source = input('certificate-type').value;
    const provider = source === 'acme' ? input('dns-provider').value : '';
    for (const section of form.querySelectorAll('[data-for-type]')) {
      section.hidden = section.dataset.forType !== source;
    }
    input('fullchain').required = input('private-key').required = source === 'import';
    input('acme-terms').required = input('acme-email').required = source === 'acme';
    input('acme-email').disabled = input('propagation').disabled = source !== 'acme';
    input('http-description').hidden = !!provider;
    input('dns-settings').hidden = !provider;
    for (const block of form.querySelectorAll('[data-provider]')) {
      block.hidden = block.dataset.provider !== provider;
      for (const field of block.querySelectorAll('[data-credential]')) {
        field.required = !block.hidden && !field.hasAttribute('data-optional');
        field.disabled = block.hidden;
      }
    }
  }

  // Capture before the secure form handler snapshots the secret fields.
  form.addEventListener('submit', () => {
    const credentials = Object.fromEntries([...apiFields].filter(i => !i.disabled && (!i.hasAttribute('data-optional') || i.value.trim()))
      .map(i => [i.dataset.credential, i.value]));
    input('dns-credentials').value = JSON.stringify(credentials);
    if (input('certificate-type').value !== 'import') input('private-key').value = '';
  }, true);
  input('certificate-type').addEventListener('change', refresh);
  input('dns-provider').addEventListener('change', refresh);
  refresh();
})();
