(() => {
  const challenge = new URL('challenge', document.currentScript.src);
  const subtle = globalThis.crypto?.subtle;
  const encode = s => new TextEncoder().encode(s);
  const from64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const b64 = bytes => {
    let binary = '';
    for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
    return btoa(binary);
  };

  class ChallengeError extends Error {}

  async function seal(fields, op, csrf, formToken) {
    const body = new URLSearchParams({ operation: op });
    if (formToken) body.set('_form', formToken);
    const response = await fetch(challenge, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      headers: { 'X-CSRF-Token': csrf },
      body
    }).catch(() => { throw new ChallengeError('Could not reach this site. Check your connection and reload.'); });
    if (response.status === 421) {
      throw new ChallengeError('This address was rejected (HTTP 421). Open the site using its configured hostname.');
    }
    if (response.status === 403) {
      throw new ChallengeError('Access denied (HTTP 403). Check that cookies are enabled and reload this page.');
    }
    if (!response.ok) throw new ChallengeError('Secure form unavailable (HTTP ' + response.status + '). Try again later.');
    const { id, public_key } = await response.json().catch(() => ({}));
    if (!id || !public_key) throw new ChallengeError('Invalid secure form response. Reload this page.');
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

  if (document.querySelector('#credential-dialog')) {
    window.sealAction = (fields, csrf) => seal(fields, '/action-confirmation', csrf);
  }

  const notice = document.querySelector('[data-retry-after]');
  const retryAt = notice ? performance.now() + Number(notice.dataset.retryAfter) * 1000 : 0;
  if (notice) {
    const buttons = document.querySelectorAll('form[data-sealed] button');
    function tick() {
      const remaining = Math.ceil((retryAt - performance.now()) / 1000);
      for (const button of buttons) button.disabled = remaining > 0;
      if (remaining <= 0) return notice.remove();
      notice.textContent = 'Try again in ' + remaining + (remaining === 1 ? ' second.' : ' seconds.');
      setTimeout(tick, 1000);
    }
    tick();
  }
  for (const form of document.querySelectorAll('form[data-sealed]')) {
    const warn = msg => {
      form.querySelector('[data-seal-error]')?.remove();
      const area = document.createElement('div');
      area.dataset.sealError = '1';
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
      if (form.dataset.busy || performance.now() < retryAt) return;
      form.dataset.busy = '1';
      try {
        const action = new URL(form.getAttribute('action'), location.href);
        if (action.origin !== location.origin) throw new Error('Invalid origin');
        const fields = Object.fromEntries(inputs.map(i => [i.dataset.key, i.value]));
        const payload = await seal(fields, action.pathname, form.elements._csrf.value, form.elements._form?.value);
        const box = document.createElement('input');
        box.type = 'hidden';
        box.name = '_sealed';
        box.value = payload;
        form.append(box);
        for (const input of inputs) input.disabled = true;
        HTMLFormElement.prototype.submit.call(form);
        // Attachments leave this document open. A second export must ask
        // for fresh credentials and send a single, new sealed envelope.
        if (form.hasAttribute('data-download')) {
          box.remove();
          for (const input of inputs) input.disabled = false;
          delete form.dataset.busy;
        }
      } catch (error) {
        delete form.dataset.busy;
        if (error instanceof ChallengeError) warn(error.message);
        else if (error.name === 'NotSupportedError') warn('This browser does not support the required Web Crypto algorithms. Update it and retry.');
        else warn('Could not encrypt this form. Reload the page and try again.');
      }
    });
  }
})();
