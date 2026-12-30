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

// ---------- Nostr signer (NIP-46) ----------

// The key's names, as {names} or (before 0.6.0) {name}
const approvalNames = info => (info.names && info.names.length ? info.names : info.name ? [info.name] : []);
const nostrNames = info => {
  const list = approvalNames(info);
  return list.length > 2 ? `${list.slice(0, -1).join(', ')} and ${list.at(-1)}` : list.join(' and ');
};

const shortKey = text => (text.length > 20 ? `${text.slice(0, 12)}…${text.slice(-6)}` : text);

async function nostrInfo() {
  const nostr = await api('GET', '/api/nostr/info');
  if (nostr.sealed) throw new Error('Your Nostr key is locked, as after every restart. Open Clau’s setup page on your Umbrel and unlock it with its password.');
  if (!nostr.enabled) throw new Error('Clau’s Nostr signer isn’t set up. Add a key and a name in Clau’s setup page.');
  return nostr;
}

// #/nostr: make a bunker:// link, or paste an app's nostrconnect:// link.
// #/nostr?uri=nostrconnect://… comes from apps using NIP-46's nostrconnect_url.
async function showNostr() {
  const stop = blocker();
  if (stop) return fail('Can’t use the signer here', stop);
  let nostr;
  try {
    nostr = await nostrInfo();
  } catch (e) {
    return fail('Nostr signer', esc(e.message));
  }
  const uri = new URLSearchParams(location.hash.slice(location.hash.indexOf('?') + 1)).get('uri');
  if (uri) return startApproval({type: 'nostrconnect', uri});
  render(`<p class="eyebrow">Nostr signer</p>
    <h1>Connect an app to <span class="name">${esc(nostrNames(nostr))}</span></h1>
    <p class="muted">Clau keeps your Nostr key (<code>${esc(shortKey(nostr.npub))}</code>) and signs for the apps you
      approve with your passkey. The key never leaves Clau.</p>
    <h2>With a bunker link</h2>
    <p>For apps that ask for a <em>bunker</em> or <em>remote signer</em> link.</p>
    <div class="actions"><button type="button" class="primary" id="link">Create a link</button></div>
    <form id="connect" class="inline" novalidate>
      <h2>With the app’s link</h2>
      <label for="uri">Paste the app’s <code>nostrconnect://</code> link</label>
      <div class="row"><input id="uri" autocomplete="off" spellcheck="false" placeholder="nostrconnect://…">
        <button type="submit">Continue</button></div>
    </form>`);
  document.getElementById('link').onclick = () => startApproval({type: 'link'});
  document.getElementById('connect').onsubmit = event => {
    event.preventDefault();
    startApproval({type: 'nostrconnect', uri: document.getElementById('uri').value});
  };
}

async function startApproval(request) {
  try {
    showApproval(await api('POST', '/api/nostr/approvals', request));
  } catch (e) {
    fail('Can’t connect this app', esc(e.message));
  }
}

// #/nostr/approve?id=…: where apps send you (NIP-46 auth_url)
async function showApprovalById() {
  const stop = blocker();
  if (stop) return fail('Can’t approve here', stop);
  const id = new URLSearchParams(location.hash.slice(location.hash.indexOf('?') + 1)).get('id');
  try {
    showApproval(await api('GET', `/api/nostr/approval?id=${encodeURIComponent(id || '')}`));
  } catch (e) {
    fail('Can’t approve this app', esc(e.message));
  }
}

// Several names: whose passkey is on this device?
const namePicker = names => (names.length > 1 ? `<label for="approve-as">Use the passkey of</label>
  <select id="approve-as">${names.map(n => `<option>${esc(n)}</option>`).join('')}</select>` : '');

// Sign this challenge as the picked name: a version 1 sign-in at Clau itself.
// Returns the response for Clau's server to check
async function signAtClau(names, challenge) {
  const select = document.getElementById('approve-as');
  const name = select ? select.value : names[0];
  const {records} = await deviceRecords(name);
  if (!records.length) {
    throw new Error(`${name} has no passkey on this ID manager yet. Add one first, from Clau’s home page${names.length > 1 ? ', or pick another name' : ''}.`);
  }
  const signed = await signIn({version: 1, domain: name, challenge, callbackUrl: `${location.origin}/`}, records);
  return new URL(signed).hash.slice(1);
}

const passkeyError = e => (e.name === 'NotAllowedError' ? 'Cancelled, or none of this name’s passkeys is on this device.' : e.message);

// #/confirm?id=…: something asked for on the setup page that takes a passkey
// or the Nostr key's password (and, to set one, a new password)
async function showConfirm() {
  const stop = blocker();
  if (stop) return fail('Can’t confirm here', stop);
  const id = new URLSearchParams(location.hash.slice(location.hash.indexOf('?') + 1)).get('id') || '';
  let request;
  try {
    request = await api('GET', `/api/confirm?id=${encodeURIComponent(id)}`);
  } catch (e) {
    return fail('Nothing to confirm', esc(e.message));
  }
  const {proofs} = request;
  if (!proofs.length) return fail('Nothing to confirm', 'Clau can’t do this right now. Start again from its setup page.');
  const passwordOnly = proofs.length === 1 && proofs[0] === 'password';
  // The username is for password managers, to tell this password from others
  const passwordField = `<label for="password">${request.newPassword ? 'Current password' : 'Password'}</label>
    <input id="password" type="password" autocomplete="current-password">`;
  render(`<p class="eyebrow">Clau’s setup page asks</p>
    <h1>${esc(request.title)}</h1>
    ${request.text.map(line => `<p>${esc(line)}</p>`).join('')}
    <p class="warn">Only continue if you just asked for this on Clau’s setup page.</p>
    <form id="confirm-form" class="stack" novalidate>
      <input type="text" name="username" autocomplete="username" value="Clau Nostr key" hidden>
      ${request.newPassword ? `<label for="new-password">New password</label>
        <span class="hint">At least 12 characters. Four or five random words are strong and easy to type.</span>
        <input id="new-password" type="password" autocomplete="new-password">
        <label for="new-password-2">New password again</label>
        <input id="new-password-2" type="password" autocomplete="new-password">` : ''}
      ${passwordOnly ? passwordField : ''}
      ${proofs.includes('passkey') ? namePicker(request.names) : ''}
      <div class="actions"><button type="submit" class="primary" data-proof="${esc(proofs[0])}">${esc(request.button)}${proofs[0] === 'passkey' ? ' with passkey' : ''}</button>
        <button type="button" id="deny">Cancel</button></div>
      ${proofs.includes('passkey') && proofs.includes('password') ? `<details><summary>Use the password instead</summary><div class="stack">
        ${passwordField}
        <div class="actions"><button type="submit" data-proof="password">${esc(request.button)} with password</button></div></div></details>` : ''}
    </form>
    <div id="confirm-error"></div>`);
  const value = field => (document.getElementById(field) || {value: ''}).value;
  if (passwordOnly && !request.newPassword) document.getElementById('password').focus();
  document.getElementById('deny').onclick = async () => {
    await api('POST', '/api/confirm/deny', {id}).catch(() => {});
    render('<h1>Cancelled</h1><p class="muted">Nothing was changed.</p>');
  };
  document.getElementById('confirm-form').onsubmit = async event => {
    event.preventDefault();
    // Enter in the password field uses the password, not the first button
    const typed = document.activeElement && document.activeElement.id === 'password';
    const proof = typed ? 'password' : event.submitter.dataset.proof;
    const buttons = [...event.target.querySelectorAll('button')];
    const error = document.getElementById('confirm-error');
    error.innerHTML = '';
    for (const button of buttons) button.disabled = true;
    try {
      const answer = {id};
      if (request.newPassword) {
        answer.newPassword = value('new-password');
        if (answer.newPassword !== value('new-password-2')) throw new Error('The two new passwords are different.');
        if ([...answer.newPassword].length < 12) throw new Error('Use at least 12 characters.');
      }
      if (proof === 'password') {
        answer.password = value('password');
        if (!answer.password) throw new Error('Enter the password.');
      } else if (proof === 'passkey') {
        answer.response = await signAtClau(request.names, request.challenge);
      }
      const result = await api('POST', '/api/confirm', answer);
      if (!result.ok) throw new Error(result.reason);
      if (result.nsec) {
        return render(`<h1>Your Nostr secret key</h1>
          <p class="warn">Keep it somewhere safe, such as a password manager, then close this page. Anyone who has it can
            post as you, forever.</p>
          <div class="record"><div class="record-row"><span class="label">nsec</span><code class="value">${esc(result.nsec)}</code>
            <button type="button" class="copy" data-copy="${esc(result.nsec)}">Copy</button></div></div>`);
      }
      render('<h1>Done</h1><p class="ok">Confirmed. You can close this page and go back to Clau’s setup page.</p>');
    } catch (e) {
      for (const button of buttons) button.disabled = false;
      error.innerHTML = `<p class="error">${esc(passkeyError(e))}</p>`;
    }
  };
}

function showApproval(approval) {
  const client = approval.app || {};
  const appName = client.name || 'An app';
  const appLine = client.url ? ` (<a href="${esc(client.url)}" target="_blank" rel="noopener noreferrer">${esc(client.url.replace(/^https?:\/\//, ''))}</a>)` : '';
  const header = approval.type === 'link'
    ? `<p class="eyebrow">Nostr signer</p><h1>Create a connection link</h1>
      <p>Approving with your passkey makes a <code>bunker://</code> link for <strong>one</strong> app. It works once, in the
        next 10 minutes.</p>`
    : `<p class="eyebrow">Nostr signer</p><h1><span class="site">${esc(appName)}</span>${appLine} wants to use your Nostr key</h1>
      <p class="muted">App key <code>${esc(shortKey(client.pubkey || ''))}</code>. Names and links are what the app says about itself.</p>`;
  render(`${header}
    <p>Once connected, the app can sign any event and encrypt or decrypt messages as <strong>${esc(nostrNames(approval))}</strong>
      (<code>${esc(shortKey(approval.npub))}</code>), until you remove it in Clau’s setup page.</p>
    ${namePicker(approvalNames(approval))}
    <div class="actions"><button type="button" class="primary" id="approve">Approve with passkey</button>
      <button type="button" id="deny">${approval.type === 'link' ? 'Cancel' : 'Deny'}</button></div>`);
  document.getElementById('deny').onclick = async () => {
    await api('POST', '/api/nostr/deny', {id: approval.id}).catch(() => {});
    render(`<h1>${approval.type === 'link' ? 'Cancelled' : 'Refused'}</h1><p class="muted">Nothing was connected.</p>`);
  };
  document.getElementById('approve').onclick = async event => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      const result = await api('POST', '/api/nostr/approve', {id: approval.id, response: await signAtClau(approvalNames(approval), approval.challenge)});
      if (!result.ok) throw new Error(result.reason);
      if (result.bunker) {
        return render(`<h1>Your connection link</h1>
          <p>Paste it into your Nostr app, where it asks for a <em>bunker</em> or <em>remote signer</em> link.
            It works once, in the next 10 minutes.</p>
          <div class="record"><div class="record-row"><span class="label">Link</span><code class="value">${esc(result.bunker)}</code>
            <button type="button" class="copy" data-copy="${esc(result.bunker)}">Copy</button></div></div>`);
      }
      render(`<h1>Connected</h1><p class="ok"><strong>${esc((result.app && result.app.name) || appName)}</strong> can now
        use your Nostr key. Go back to it.</p>`);
    } catch (e) {
      button.disabled = false;
      app.insertAdjacentHTML('beforeend', `<p class="error">${esc(passkeyError(e))}</p>`);
    }
  };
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
  api('GET', '/api/nostr/info').then(nostr => {
    if (nostr.enabled && (location.hash === '' || location.hash === '#/')) {
      app.insertAdjacentHTML('beforeend', `<p class="muted"><a href="#/nostr">Connect a Nostr app</a> to ${esc(nostrNames(nostr))}’s key.</p>`);
    }
  }).catch(() => {});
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
    if (location.hash.startsWith('#/confirm')) return await showConfirm();
    if (location.hash.startsWith('#/nostr/approve')) return await showApprovalById();
    if (location.hash.startsWith('#/nostr')) return await showNostr();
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
