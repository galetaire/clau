'use strict';

// Shared by the setup and sign-in pages. The encodings follow
// htools-org/handshake-login (version 0) exactly, so sites using it can verify
// what Clau signs: btoa/atob on "binary strings", standard base64 with the
// padding stripped from keyId and pubKey, prefix = sha256(name + hostname).
const Clau = (() => {
  const bin = buffer => String.fromCharCode(...new Uint8Array(buffer));
  const bytes = text => Uint8Array.from(text, c => c.charCodeAt(0) & 0xff);
  const b64 = buffer => btoa(bin(buffer));
  const unb64 = text => bytes(atob(text));
  const hex = buffer => [...new Uint8Array(buffer)].map(b => b.toString(16).padStart(2, '0')).join('');

  const sha256 = async text => crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  const sha256hex = async text => hex(await sha256(text));
  const prefix = async (name, hostname) => (await sha256hex(name + hostname)).slice(0, 16);

  function parseRecord(value) {
    const fields = {};
    for (const part of String(value).replace(/^"|"$/g, '').split(';')) {
      const at = part.indexOf('=');
      if (at > 0) fields[part.slice(0, at).trim()] = part.slice(at + 1).trim();
    }
    return fields;
  }

  // An SPKI public key in the PEM text the fingerprint is computed over.
  // Imported first, so a broken key fails here and not at the site.
  async function pem(spki) {
    const key = await crypto.subtle.importKey('spki', spki, {name: 'ECDSA', namedCurve: 'P-256'}, true, ['verify']);
    return `-----BEGIN PUBLIC KEY-----\n${b64(await crypto.subtle.exportKey('spki', key))}\n-----END PUBLIC KEY-----`;
  }

  const NAME_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
  const cleanName = text => String(text || '').trim().toLowerCase().replace(/\/+$/, '').replace(/\.$/, '');

  const esc = text => String(text ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));

  async function api(method, url, body, headers = {}) {
    const res = await fetch(url, {
      method,
      headers: body ? {'Content-Type': 'application/json', ...headers} : headers,
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  // A record to publish, with copy buttons (handled by bindCopy)
  function recordCard({name, value, note = ''}) {
    // One TXT string holds 255 bytes; longer values go in as several strings
    const long = value.length > 255;
    return `<div class="record">
      <div class="record-row"><span class="label">Name</span><code>${esc(name)}</code>
        <button type="button" class="copy" data-copy="${esc(name)}">Copy</button></div>
      <div class="record-row"><span class="label">Type</span><code>TXT</code></div>
      <div class="record-row"><span class="label">Value</span><code class="value">${esc(value)}</code>
        <button type="button" class="copy" data-copy="${esc(value)}">Copy</button></div>
      ${long ? `<p class="note">This value is ${value.length} characters; a TXT string holds 255. If your DNS host
        doesn't split it for you, enter it as two strings: <code>"${esc(value.slice(0, 255))}" "${esc(value.slice(255))}"</code></p>` : ''}
      ${note ? `<p class="note">${note}</p>` : ''}
    </div>`;
  }

  function bindCopy(root) {
    for (const button of root.querySelectorAll('[data-copy]')) {
      button.onclick = async () => {
        try {
          await navigator.clipboard.writeText(button.dataset.copy);
          button.textContent = 'Copied';
        } catch (e) {
          button.textContent = 'Select and copy';
        }
        setTimeout(() => (button.textContent = 'Copy'), 1500);
      };
    }
  }

  return {bin, bytes, b64, unb64, sha256, sha256hex, prefix, parseRecord, pem, NAME_RE, cleanName, esc, api, recordCard, bindCopy};
})();
