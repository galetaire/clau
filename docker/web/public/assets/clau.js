'use strict';

// Shared by the setup and sign-in pages. The encodings follow
// htools-org/handshake-login (version 0) exactly, so sites using it can verify
// what Clau signs: btoa/atob on "binary strings", standard base64 with the
// padding stripped from keyId and pubKey, prefix = sha256(name + hostname).
// Version 1 (PROTOCOL-V1.md) uses base64url and the same records; its
// functions here must match lib/auth.js, which test/v1.test.js checks.
const Clau = (() => {
  const bin = buffer => String.fromCharCode(...new Uint8Array(buffer));
  const bytes = text => Uint8Array.from(text, c => c.charCodeAt(0) & 0xff);
  const b64 = buffer => btoa(bin(buffer));
  const unb64 = text => bytes(atob(text));
  const b64url = buffer => b64(buffer).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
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

  // ---------- version 1 ----------

  const V1_TAG = 'hns-login/1';
  const CHALLENGE_RE = /^[\x21-\x7e]{16,256}$/;
  // WebAuthn's challenge: the SHA-256 of the name, the asking site's origin,
  // its challenge and the time, so the signature only works for that site
  const v1Challenge = ({name, origin, challenge, time}) =>
    crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${V1_TAG}\n${name}\n${origin}\n${challenge}\n${time}`));
  // The callback URL's fragment: hns-login=<base64url of the JSON response>
  function v1Fragment({name, time, assertion}) {
    const response = {
      v: 1, name, time,
      keyId: b64url(assertion.rawId),
      clientDataJSON: b64url(assertion.response.clientDataJSON),
      authenticatorData: b64url(assertion.response.authenticatorData),
      signature: b64url(assertion.response.signature),
    };
    return `hns-login=${b64url(new TextEncoder().encode(JSON.stringify(response)))}`;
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
    if (!res.ok) throw Object.assign(new Error(data.error || `HTTP ${res.status}`), {status: res.status});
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

  // navigator.clipboard only exists on HTTPS pages, and the setup page is
  // plain HTTP behind the Umbrel login: there, copy through a hidden textarea.
  function copyText(text) {
    if (window.isSecureContext && navigator.clipboard) return navigator.clipboard.writeText(text);
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.cssText = 'position: fixed; top: 0; left: 0; opacity: 0';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    area.remove();
    return ok ? Promise.resolve() : Promise.reject(new Error('copy refused'));
  }

  // If copying fails anyway, select the text next to the button for a manual copy
  function selectNear(button) {
    const code = button.parentElement && button.parentElement.querySelector('code');
    if (!code) return;
    const range = document.createRange();
    range.selectNodeContents(code);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  }

  function bindCopy(root) {
    for (const button of root.querySelectorAll('[data-copy]')) {
      button.onclick = async () => {
        try {
          await copyText(button.dataset.copy);
          button.textContent = 'Copied';
        } catch (e) {
          selectNear(button);
          button.textContent = 'Press Ctrl+C';
        }
        setTimeout(() => (button.textContent = 'Copy'), 1500);
      };
    }
  }

  return {bin, bytes, b64, b64url, unb64, V1_TAG, CHALLENGE_RE, v1Challenge, v1Fragment, sha256, sha256hex, prefix, parseRecord, pem, NAME_RE, cleanName, esc, api, recordCard, bindCopy};
})();
