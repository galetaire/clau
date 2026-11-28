'use strict';

// The pages sites send you to (#/login, as handshake-login's generateRequestUrl
// builds it), passkey registration (#/register), and the result of a test
// sign-in started from Clau's setup page (/check).
const {esc, api, recordCard, bindCopy} = Clau;
const app = document.getElementById('app');
let info = {hostname: ''};

const render = html => {
  app.innerHTML = html;
  bindCopy(app);
};

function fail(title, message) {
  render(`<h1>${esc(title)}</h1><p class="error">${message}</p>`);
}

// #/login?state=..&id=..&callbackUrl=.. with base64 values (keeping their "="),
// and v=1 from sites that support version 1 (PROTOCOL-V1.md)
function parseRequest(hash) {
  const query = hash.slice(hash.indexOf('?') + 1);
  const params = {};
  let version = 0;
  for (const part of query.split('&')) {
    const at = part.indexOf('=');
    if (at <= 0) continue;
    const key = part.slice(0, at);
    const value = decodeURIComponent(part.slice(at + 1));
    if (key === 'v') version = value === '1' ? 1 : 0;
    else if (['state', 'id', 'callbackUrl'].includes(key)) params[key] = atob(value);
  }
  return {version, domain: Clau.cleanName(params.id), challenge: params.state || '', callbackUrl: params.callbackUrl || ''};
}

// The _auth records for a name on this ID manager
async function deviceRecords(name) {
  const owner = `${await Clau.prefix(name, location.hostname)}._auth.${name}`;
  const answer = await api('GET', `/api/txt?name=${encodeURIComponent(owner)}`);
  const records = answer.values.map(Clau.parseRecord).filter(r => r.v === '0' && r.keyId && r.pubKey && r.fingerprint);
  return {owner, records};
}

// Passkeys need HTTPS (a secure context) and this ID manager's own hostname:
// both are part of the passkey and of the record's name.
function blocker() {
  if (!window.isSecureContext || !window.PublicKeyCredential) {
    return 'Passkeys need this page over HTTPS. Open it at your ID manager’s https:// address.';
  }
  if (info.hostname && location.hostname !== info.hostname) {
    return `Open this at <a href="https://${esc(info.hostname)}/${esc(location.hash)}">https://${esc(info.hostname)}</a>.
      Passkeys and records are tied to that hostname.`;
  }
  if (!info.hostname) return 'Set this ID manager’s hostname in Clau’s setup page first.';
  return '';
}

// ---------- registration ----------

async function register(name, existing) {
  const userId = new Uint8Array(await Clau.sha256(`clau:${name}`)).slice(0, 16);
  const credential = await navigator.credentials.create({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rp: {name: 'Handshake ID (Clau)', id: location.hostname},
      user: {id: userId, name, displayName: name},
      // P-256 only: what handshake-login's verifier accepts
      pubKeyCredParams: [{type: 'public-key', alg: -7}],
      authenticatorSelection: {userVerification: 'required', residentKey: 'discouraged'},
      // Don't register the same authenticator twice for this name
      excludeCredentials: existing.map(r => ({type: 'public-key', id: Clau.unb64(r.keyId)})),
      attestation: 'none',
      timeout: 120000,
    },
  });
  const spki = credential.response.getPublicKey && credential.response.getPublicKey();
  if (!spki || credential.response.getPublicKeyAlgorithm() !== -7) {
    throw new Error('This browser or authenticator didn’t give a P-256 key. Try another browser or device.');
  }
  const pem = await Clau.pem(spki);
  const pubKey = pem.split('\n')[1].replace(/=+$/, '');
  return {
    fingerprint: await Clau.sha256hex(pem),
    keyId: Clau.b64(credential.rawId).replace(/=+$/, ''),
    pubKey,
  };
}

function recordValue(r) {
  return `v=0;fingerprint=${r.fingerprint};keyId=${r.keyId};pubKey=${r.pubKey}`;
}

// Register a passkey for a name, show its record, and wait for it to be published.
// onPublished runs once the resolver sees it (to go on signing in).
async function showRegister(name, {onPublished, intro = ''} = {}) {
  const stop = blocker();
  if (stop) return fail('Can’t register here', stop);
  const {owner, records} = await deviceRecords(name);
  const relative = owner.slice(0, -(name.length + 1));
  render(`${intro || `<h1>Add a passkey for <span class="name">${esc(name)}</span></h1>`}
    <p>Your phone, computer or security key creates a key pair. The private key never leaves it;
      you publish the public key in <strong>${esc(name)}</strong>’s DNS zone.</p>
    ${records.length ? `<p class="warn">${esc(name)} already has a passkey on this ID manager. Sites using version 1 of
      Login with Handshake accept every passkey you publish, so you can <strong>add</strong> this one as a second record.
      Sites using the original handshake-login library (version 0) only read one record: if you sign in at those,
      <strong>replace</strong> the old record instead.</p>` : ''}
    <div class="actions"><button type="button" class="primary" id="create">Create passkey</button></div>`);
  document.getElementById('create').onclick = async event => {
    const button = event.currentTarget;
    button.disabled = true;
    let record;
    try {
      record = await register(name, records);
    } catch (e) {
      button.disabled = false;
      const reason = e.name === 'InvalidStateError' ? 'This authenticator already has a passkey for this name.'
        : e.name === 'NotAllowedError' ? 'Cancelled, or the authenticator didn’t respond.' : e.message;
      return app.insertAdjacentHTML('beforeend', `<p class="error">${esc(reason)}</p>`);
    }
    try {
      localStorage.setItem(`clau:pending:${name}`, JSON.stringify(record));
    } catch (e) {
      // only a convenience
    }
    showPublish(name, relative, owner, record, onPublished);
  };
}

function showPublish(name, relative, owner, record, onPublished) {
  render(`<h1>Publish your passkey</h1>
    <p>Add this record to <strong>${esc(name)}</strong>’s zone at your DNS host (for example Yeil), then check.</p>
    ${recordCard({name: relative, value: recordValue(record), note: `Full name: <code>${esc(owner)}</code>`})}
    <div class="actions"><button type="button" class="primary" id="recheck">Check again</button></div>
    <p class="muted" id="status">DNS hosts usually publish within a few minutes.</p>`);
  document.getElementById('recheck').onclick = async event => {
    const button = event.currentTarget;
    const status = document.getElementById('status');
    button.disabled = true;
    status.textContent = 'Checking…';
    try {
      const {records} = await deviceRecords(name);
      if (records.some(r => r.fingerprint === record.fingerprint)) {
        try {
          localStorage.removeItem(`clau:pending:${name}`);
        } catch (e) {
          // ignore
        }
        if (onPublished) return onPublished();
        return render(`<h1>Ready</h1><p class="ok">The passkey for <strong>${esc(name)}</strong> is published.
          Sites that support Login with Handshake can now sign you in with it.</p>`);
      }
      status.textContent = 'Not visible yet. Wait a minute and check again.';
    } catch (e) {
      status.textContent = e.message;
    }
    button.disabled = false;
  };
}

// ---------- sign-in ----------

async function signIn(request, records) {
  const url = new URL(request.callbackUrl);
  // Version 1 signs the site's origin, its challenge and the time, not the bare challenge
  const time = Math.floor(Date.now() / 1000);
  const challenge = request.version === 1
    ? await Clau.v1Challenge({name: request.domain, origin: url.origin, challenge: request.challenge, time})
    : Clau.bytes(request.challenge);
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge,
      rpId: location.hostname,
      allowCredentials: records.map(r => ({type: 'public-key', id: Clau.unb64(r.keyId)})),
      userVerification: 'required',
      timeout: 120000,
    },
  });
  const keyId = Clau.b64(assertion.rawId).replace(/=+$/, '');
  const record = records.find(r => r.keyId.replace(/=+$/, '') === keyId);
  if (!record) throw new Error('The authenticator used a passkey that isn’t in the records.');
  const pem = await Clau.pem(Clau.unb64(record.pubKey));
  if (await Clau.sha256hex(pem) !== record.fingerprint) {
    throw new Error('The published record is inconsistent (its fingerprint doesn’t match its key). Register the passkey again.');
  }
  if (request.version === 1) {
    url.hash = Clau.v1Fragment({name: request.domain, time, assertion});
    return url.toString();
  }
  // ResponseData, as handshake-login's generateResponseData builds it
  const response = {
    domain: btoa(request.domain),
    deviceId: btoa(await Clau.prefix(request.domain, location.hostname)),
    publicKey: btoa(pem),
    strategy: btoa('WebAuthnStrategy'),
    signed: Clau.b64(assertion.response.signature),
    clientDataJSON: Clau.b64(assertion.response.clientDataJSON),
    authenticatorData: Clau.b64(assertion.response.authenticatorData),
  };
  url.hash = btoa(JSON.stringify(response));
  return url.toString();
}

async function showLogin() {
  let request;
  try {
    request = parseRequest(location.hash);
  } catch (e) {
    return fail('This sign-in link is broken', 'Go back to the site and start again.');
  }
  let callback;
  try {
    callback = new URL(request.callbackUrl);
  } catch (e) {
    callback = null;
  }
  if (!Clau.NAME_RE.test(request.domain) || !request.challenge || !callback || !/^https?:$/.test(callback.protocol) ||
      (request.version === 1 && !Clau.CHALLENGE_RE.test(request.challenge))) {
    return fail('This sign-in link is broken', 'Go back to the site and start again.');
  }
  const stop = blocker();
  if (stop) return fail('Can’t sign in here', stop);

  const site = callback.protocol === 'https:' ? callback.host : `${callback.host} (not secure)`;
  const insecure = callback.protocol !== 'https:' && !/(^|\.)localhost$/.test(callback.hostname) && !['127.0.0.1', '[::1]'].includes(callback.hostname);
  const header = `<p class="eyebrow">Login with Handshake</p>
    <h1>Sign in to <span class="site">${esc(site)}</span></h1>
    <p>as <span class="name">${esc(request.domain)}</span></p>
    ${insecure ? '<p class="warn">This site doesn’t use HTTPS, so your sign-in could be intercepted on the way back to it.</p>' : ''}
    ${request.version === 1
      ? `<p class="muted">Signing in proves to <strong>${esc(callback.host)}</strong> that you own ${esc(request.domain)}.
        The signature only works at ${esc(callback.host)}, for the next few minutes.</p>`
      : `<p class="warn">This site uses version 0 of Login with Handshake, so the signature isn’t tied to it.
        Only continue if you just asked <strong>${esc(callback.host)}</strong> to sign you in.</p>`}`;

  const {records} = await deviceRecords(request.domain);
  if (!records.length) {
    return showRegister(request.domain, {
      intro: `${header}<h2>First, add a passkey</h2>`,
      onPublished: showLogin,
    });
  }
  render(`${header}
    <div class="actions"><button type="button" class="primary" id="go">Sign in with passkey</button>
      <button type="button" id="cancel">Cancel</button></div>`);
  document.getElementById('cancel').onclick = () => (history.length > 1 ? history.back() : window.close());
  document.getElementById('go').onclick = async event => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      location.replace(await signIn(request, records));
    } catch (e) {
      button.disabled = false;
      const reason = e.name === 'NotAllowedError' ? 'Cancelled, or none of this name’s passkeys is on this device.' : e.message;
      app.insertAdjacentHTML('beforeend', `<p class="error">${esc(reason)}</p>`);
    }
  };
}

// ---------- test result ----------

async function showCheck() {
  const t = new URLSearchParams(location.search).get('t');
  const response = location.hash.slice(1);
  history.replaceState(null, '', '/check');
  if (!t || !response) return fail('Nothing to check', 'Start a test sign-in from Clau’s setup page.');
  render('<h1>Checking the sign-in…</h1>');
  try {
    const result = await api('POST', '/api/test/verify', {t, response});
    if (result.ok) {
      render(`<h1>It works</h1><p class="ok">Signed in as <strong>${esc(result.name)}</strong> with version
        ${result.version} of Login with Handshake. Clau checked the signature, the passkey’s site and the record in
        ${esc(result.name)}’s zone, as a strict site would${result.version === 1 ? ', and that the signature was made for this site' : ''}.</p>
        ${result.keyId ? `<p class="muted">This device signed with passkey <code>${esc(result.keyId.length > 14
          ? `${result.keyId.slice(0, 8)}…${result.keyId.slice(-4)}` : result.keyId)}</code>, as listed in Clau’s setup page.</p>` : ''}
        ${result.dnssec ? '' : `<p class="warn">The resolver didn’t mark the answers as DNSSEC-validated. Sites that
          check this will refuse the sign-in: make sure Clau asks a validating resolver such as Dit, and that
          ${esc(result.name)}’s zone is signed.</p>`}`);
    } else {
      fail('The sign-in didn’t verify', esc(result.reason));
    }
  } catch (e) {
    fail('The sign-in didn’t verify', esc(e.message));
  }
}

// ---------- home ----------

function showHome() {
  render(`<p class="eyebrow">Handshake ID manager</p>
    <h1>${esc(info.hostname || location.hostname)}</h1>
    <p>Sites that support Login with Handshake send you here to sign in with your name.</p>
    <form id="reg" class="inline" novalidate>
      <label for="name">Add a passkey for a name</label>
      <div class="row"><input id="name" autocomplete="off" spellcheck="false" placeholder="galetaire">
        <button type="submit" class="primary">Continue</button></div>
    </form>`);
  document.getElementById('reg').onsubmit = event => {
    event.preventDefault();
    const name = Clau.cleanName(document.getElementById('name').value);
    if (!Clau.NAME_RE.test(name)) return;
    location.hash = `#/register?name=${encodeURIComponent(name)}`;
  };
}

async function route() {
  try {
    info = await api('GET', '/api/info');
  } catch (e) {
    // keep defaults; blocker() explains
  }
  try {
    if (location.pathname === '/check') return await showCheck();
    if (location.hash.startsWith('#/login')) return await showLogin();
    if (location.hash.startsWith('#/register')) {
      const name = Clau.cleanName(new URLSearchParams(location.hash.slice(location.hash.indexOf('?') + 1)).get('name'));
      if (!Clau.NAME_RE.test(name)) return showHome();
      let pending = null;
      try {
        pending = JSON.parse(localStorage.getItem(`clau:pending:${name}`) || 'null');
      } catch (e) {
        pending = null;
      }
      if (pending && !blocker()) {
        const owner = `${await Clau.prefix(name, location.hostname)}._auth.${name}`;
        return showPublish(name, owner.slice(0, -(name.length + 1)), owner, pending);
      }
      return await showRegister(name);
    }
    return showHome();
  } catch (e) {
    fail('Something went wrong', esc(e.message));
  }
}

window.addEventListener('hashchange', route);
route();
