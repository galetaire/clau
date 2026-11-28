'use strict';

// The guestbook's three pages: / (messages and sign-in), /callback (where the
// ID manager sends you back, with the response in the URL's fragment) and
// /debug (what the last sign-in from this browser sent, received and checked).
const app = document.getElementById('app');

const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const shortId = id => (id && id.length > 14 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id || '');
const when = iso => new Date(iso).toLocaleString(undefined, {dateStyle: 'medium', timeStyle: 'short'});

async function api(method, url, body) {
  const res = await fetch(url, {
    method, credentials: 'same-origin',
    headers: body ? {'Content-Type': 'application/json', 'X-Guestbook': '1'} : {'X-Guestbook': '1'},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// How a signature was made, in a few tags
function badges(entry) {
  return `<span class="tag">v${esc(entry.version)}</span>
    ${entry.dnssec ? '<span class="tag ok" title="Every record was validated with DNSSEC">DNSSEC</span>' : '<span class="tag warn" title="The resolver didn’t validate the records with DNSSEC">no DNSSEC</span>'}
    ${entry.keyId ? `<span class="tag key" title="The passkey that signed: ${esc(entry.keyId)}">${esc(shortId(entry.keyId))}</span>` : ''}`;
}

// ---------- the guestbook ----------

function signInForm(state) {
  const modes = Object.entries(state.modes).map(([key, label], i) => `<label class="choice">
      <input type="radio" name="mode" value="${esc(key)}"${i === 0 ? ' checked' : ''}> ${esc(label)}</label>`).join('');
  return `<form id="sign-in" class="panel" novalidate>
    <h2>Sign the guestbook</h2>
    <p class="muted">Sign in with your Handshake name. Your ID manager asks your passkey to sign, and this site checks
      the signature against the key in your name’s DNS records.</p>
    <label for="name">Handshake name</label>
    <div class="row"><input id="name" name="name" placeholder="galetaire" autocomplete="username" spellcheck="false" required>
      <button type="submit" class="primary">Sign in</button></div>
    <details class="options">
      <summary>Test options</summary>
      <fieldset><legend>Protocol</legend>${modes}</fieldset>
      <label class="choice"><input type="checkbox" id="dnssec"> Require DNSSEC (refuse records the resolver didn’t validate)</label>
      <p class="note">Signatures are bound to <code>${esc(state.origin)}</code>. Records are looked up through <code>${esc(state.resolver)}</code>.</p>
    </details>
    <p class="error" id="sign-in-error" hidden></p>
  </form>`;
}

function composer(user) {
  return `<form id="compose" class="panel" novalidate>
    <div class="signed-in"><p>Signed in as <strong class="name">${esc(user.name)}</strong> ${badges(user)}</p>
      <button type="button" id="sign-out" class="quiet">Sign out</button></div>
    <label for="text">Your message</label>
    <textarea id="text" maxlength="280" rows="3" placeholder="Hello from ${esc(user.name)}/"></textarea>
    <div class="row end"><span class="note" id="count">280</span><button type="submit" class="primary">Sign</button></div>
    <p class="error" id="compose-error" hidden></p>
  </form>`;
}

function messageList(messages) {
  if (!messages.length) return '<p class="muted empty">No one has signed yet. Be the first.</p>';
  return `<ol class="messages">${messages.map(m => `<li>
    <p class="text">${esc(m.text)}</p>
    <p class="meta"><span class="name">${esc(m.name)}/</span> <time datetime="${esc(m.at)}">${esc(when(m.at))}</time> ${badges(m)}</p>
  </li>`).join('')}</ol>`;
}

// Sign-ins are bound to the guestbook's address, so they only work there
function elsewhere(state) {
  if (!state.origin) {
    return `<section class="panel"><h2>Not set up yet</h2>
      <p class="muted">This guestbook has no address yet. Its owner sets one in the guestbook’s setup page.</p></section>`;
  }
  return `<section class="panel"><h2>Sign at ${esc(new URL(state.origin).host)}</h2>
    <p class="muted">Signatures are tied to the guestbook’s own address, so signing in only works there.</p>
    <p><a class="button primary" href="${esc(state.origin)}/">Open ${esc(state.origin)}</a></p></section>`;
}

function renderHome(state, flash = '') {
  const here = state.origin && location.origin === state.origin;
  app.innerHTML = `${flash ? `<p class="flash">${flash}</p>` : ''}
    ${!here ? elsewhere(state) : state.user ? composer(state.user) : signInForm(state)}
    <section><h2 class="list-head">Signatures</h2>${messageList(state.messages)}</section>`;

  const signIn = document.getElementById('sign-in');
  if (signIn) {
    signIn.onsubmit = async event => {
      event.preventDefault();
      const error = document.getElementById('sign-in-error');
      const button = signIn.querySelector('button');
      button.disabled = true;
      error.hidden = true;
      try {
        const {url} = await api('POST', '/api/sign-in', {
          name: document.getElementById('name').value,
          mode: signIn.querySelector('input[name="mode"]:checked').value,
          requireDnssec: document.getElementById('dnssec').checked,
        });
        location.href = url;
      } catch (e) {
        error.textContent = e.message;
        error.hidden = false;
        button.disabled = false;
      }
    };
  }
  const compose = document.getElementById('compose');
  if (compose) {
    const text = document.getElementById('text');
    text.oninput = () => (document.getElementById('count').textContent = 280 - [...text.value].length);
    compose.onsubmit = async event => {
      event.preventDefault();
      const error = document.getElementById('compose-error');
      try {
        renderHome(await api('POST', '/api/messages', {text: text.value}));
      } catch (e) {
        error.textContent = e.message;
        error.hidden = false;
      }
    };
    document.getElementById('sign-out').onclick = async () => renderHome(await api('POST', '/api/sign-out'));
  }
}

// ---------- back from the ID manager ----------

async function renderCallback() {
  const response = location.hash.slice(1);
  // Drop the response from the address bar and history
  history.replaceState(null, '', '/callback');
  if (!response) {
    app.innerHTML = '<section class="panel"><h2>Nothing to check</h2><p>The ID manager sent you back without a response. <a href="/">Try again</a>.</p></section>';
    return;
  }
  app.innerHTML = '<p class="muted">Checking the signature…</p>';
  let result;
  try {
    result = await api('POST', '/api/sign-in/finish', {response});
  } catch (e) {
    result = {ok: false, reason: e.message};
  }
  if (result.ok) {
    renderHome(await api('GET', '/api/state'), `Signed in as <strong>${esc(result.user.name)}</strong> with version ${esc(result.user.version)}. <a href="/debug">See how</a>.`);
    history.replaceState(null, '', '/');
    return;
  }
  app.innerHTML = `<section class="panel">
    <h2>Sign-in refused</h2>
    <p class="error">${esc(result.reason)}</p>
    <div class="row"><a class="button primary" href="/">Try again</a> <a class="button" href="/debug">See the details</a></div>
  </section>`;
}

// ---------- the last sign-in, step by step ----------

const mark = ok => (ok === undefined ? '<span class="mark na">–</span>' : ok ? '<span class="mark ok">✓</span>' : '<span class="mark fail">✗</span>');

function lookupsView(lookups) {
  if (!lookups.length) return '<p class="muted">No lookups.</p>';
  return `<table class="lookups"><thead><tr><th>Name</th><th>Values</th><th>DNSSEC</th></tr></thead><tbody>${lookups.map(l => `<tr>
    <td><code>${esc(l.name)}</code></td>
    <td>${l.error ? `<span class="error">${esc(l.error)}</span>` : l.values.length ? l.values.map(v => `<code class="value">${esc(v)}</code>`).join('') : `<span class="muted">none (${esc(l.rcode || '')})</span>`}</td>
    <td>${l.error || !l.values.length ? mark() : mark(l.authenticated)}</td></tr>`).join('')}</tbody></table>`;
}

function checksView(a) {
  const r = a.response;
  if (!r) return '<p class="muted">No response came back.</p>';
  if (r.error) return `<p class="error">${esc(r.error)}</p><pre>${esc(r.raw)}</pre>`;
  const cd = r.clientData || {};
  const after = r.time ? Math.round(r.time - Date.parse(a.at) / 1000) : null;
  const verifyLookups = a.lookups.slice(a.verifyLookupsFrom || 0).filter(l => l.values.length);
  const rows = [
    ['Version', `${r.version}${r.version === 0 ? ' (not bound to this site)' : ''}`, a.mode === 'v1' ? r.version === 1 : true],
    ['Name', r.name, r.name === a.name],
    ['Assertion type', cd.type, cd.type === 'webauthn.get'],
    ['Signed at', cd.origin, cd.origin === a.idManager, `the name’s ID manager is ${a.idManager}`],
    ['Challenge', cd.challenge, cd.challenge === r.expectedChallenge, `expected ${r.expectedChallenge}`],
    ['User present', r.userPresent ? 'yes' : 'no', r.userPresent],
    ['User verified', r.userVerified ? 'yes (fingerprint, face or PIN)' : 'no', r.version === 1 ? r.userVerified : undefined],
    ...(r.version === 1 ? [['Signed', after === null ? '' : `${after} s after the request (sites accept up to 300 s either way)`, after === null ? false : Math.abs(after) <= 300], ['Passkey', r.keyId, undefined]] : [['Device prefix', r.deviceId, undefined]]),
    ['DNSSEC', verifyLookups.every(l => l.authenticated) ? 'every record validated' : 'some records not validated', a.requireDnssec ? verifyLookups.every(l => l.authenticated) : undefined],
  ];
  if (r.version === 1) rows.splice(5, 0, ['Signed text', `<pre>${esc(r.signedText)}</pre>`, undefined, 'WebAuthn’s challenge is the SHA-256 of this', true]);
  return `<table class="checks"><tbody>${rows.map(([label, value, ok, hint, raw]) => `<tr>
    <th>${esc(label)}</th><td>${raw ? value : `<code>${esc(value)}</code>`}${hint && ok === false ? `<p class="note">${esc(hint)}</p>` : hint && raw ? `<p class="note">${esc(hint)}</p>` : ''}</td><td>${mark(ok)}</td></tr>`).join('')}</tbody></table>`;
}

async function renderDebug() {
  const {attempt: a} = await api('GET', '/api/attempt');
  if (!a) {
    app.innerHTML = '<section class="panel"><h2>Last sign-in</h2><p class="muted">No sign-in from this browser yet. <a href="/">Sign in</a>, then come back here.</p></section>';
    return;
  }
  const result = a.result;
  app.innerHTML = `<section class="panel">
    <h2>Last sign-in: <span class="name">${esc(a.name)}</span></h2>
    <p>${!result ? '<span class="tag warn">Not finished</span> You didn’t come back from the ID manager yet.'
      : result.ok ? `<span class="tag ok">Signed in</span> Version ${esc(result.version)}, passkey <code>${esc(shortId(result.keyId))}</code>.`
      : `<span class="tag fail">Refused</span> ${esc(result.reason)}`}</p>
    <p class="note">Started ${esc(when(a.at))}. ${esc(a.modeLabel)}${a.requireDnssec ? ', DNSSEC required' : ''}.</p>
  </section>
  <section class="panel">
    <h3>1. The request</h3>
    <table class="checks"><tbody>
      <tr><th>ID manager</th><td><code>${esc(a.idManager || 'not found')}</code><p class="note">From the name’s <code>_idmanager</code> record.</p></td></tr>
      <tr><th>Challenge</th><td><code>${esc(a.challenge || '')}</code></td></tr>
      <tr><th>Bound to</th><td><code>${esc(a.origin)}</code><p class="note">Version 1 signatures are only valid for this site.</p></td></tr>
      ${a.requestUrl ? `<tr><th>URL</th><td><code class="value">${esc(a.requestUrl)}</code></td></tr>` : ''}
    </tbody></table>
  </section>
  <section class="panel"><h3>2. What came back, and the checks</h3>${checksView(a)}</section>
  <section class="panel"><h3>3. DNS lookups</h3>${lookupsView(a.lookups)}</section>`;
}

// ---------- start ----------

(async () => {
  try {
    if (location.pathname === '/callback') await renderCallback();
    else if (location.pathname === '/debug') await renderDebug();
    else renderHome(await api('GET', '/api/state'));
  } catch (e) {
    app.innerHTML = `<p class="error">${esc(e.message)}</p>`;
  }
})();
