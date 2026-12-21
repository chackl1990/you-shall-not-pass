(() => {
  const subtle = globalThis.crypto?.subtle;
  const encode = s => new TextEncoder().encode(s);
  const from64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const b64 = bytes => {
    let binary = '';
    for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
    return btoa(binary);
  };

  async function seal(fields, op, csrf) {
    const response = await fetch('/_gate/challenge', {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      headers: { 'X-CSRF-Token': csrf },
      body: new URLSearchParams({ operation: op })
    });
    if (!response.ok) throw new Error('Challenge unavailable');
    const { id, public_key } = await response.json();
    const peer = await subtle.importKey('spki', from64(public_key), 'X25519', false, []);
    const pair = await subtle.generateKey('X25519', false, ['deriveBits']);
    const bits = await subtle.deriveBits({ name: 'X25519', public: peer }, pair.privateKey, 256);
    const shared = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
    const key = await subtle.deriveKey({
      name: 'HKDF', hash: 'SHA-256', salt: encode(id), info: encode('secure form submission')
    }, shared, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encode(id) },
      key, encode(JSON.stringify(fields)));
    return JSON.stringify({ id, key: b64(await subtle.exportKey('spki', pair.publicKey)), iv: b64(iv), data: b64(data) });
  }

  for (const form of document.querySelectorAll('form[data-sealed]')) {
    const warn = msg => {
      const area = document.createElement('div');
      area.className = 'alert alert-danger';
      area.setAttribute('role', 'alert');
      area.textContent = msg;
      form.prepend(area);
    };
    if (!subtle) {
      warn('Secure forms require HTTPS and a browser with Web Crypto support.');
      continue;
    }
    const inputs = [...form.querySelectorAll('[data-secret]')];
    for (const input of inputs) {
      input.dataset.key = input.name;
      input.removeAttribute('name');
      input.disabled = false;
    }
    form.addEventListener('submit', async e => {
      e.preventDefault();
      if (form.dataset.busy) return;
      form.dataset.busy = '1';
      try {
        const action = new URL(form.action);
        if (action.origin !== location.origin) throw new Error('Invalid origin');
        const fields = Object.fromEntries(inputs.map(i => [i.dataset.key, i.value]));
        const payload = await seal(fields, action.pathname, form.elements._csrf.value);
        const box = document.createElement('input');
        box.type = 'hidden';
        box.name = '_sealed';
        box.value = payload;
        form.append(box);
        for (const input of inputs) input.disabled = true;
        HTMLFormElement.prototype.submit.call(form);
      } catch {
        delete form.dataset.busy;
        warn('Cannot encrypt this request. Reload the page and use a browser supporting X25519.');
      }
    });
  }
})();
