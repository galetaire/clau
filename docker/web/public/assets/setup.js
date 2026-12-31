'use strict';

// Clau's setup page, behind the Umbrel login: a sidebar with four sections,
// each at its own address (#/, #/names, #/nostr, #/settings). It runs over
// plain HTTP, so it can't use passkeys itself: it links to the sign-in pages'
// HTTPS address for that.
const {esc, recordCard, bindCopy} = Clau;
const app = document.getElementById('app');

// The session from Clau's password, kept for this tab only
const session = {
  get() {
    try {
      return sessionStorage.getItem('clau:session') || '';
    } catch (e) {
      return session.fallback || '';
    }
  },
  set(token) {
    session.fallback = token;
    try {
      if (token) sessionStorage.setItem('clau:session', token);
      else sessionStorage.removeItem('clau:session');
    } catch (e) {
      // storage blocked: it lasts until the page reloads
    }
  },
};

async function api(method, url, body) {
  try {
    return await Clau.api(method, url, body, {'X-Clau': '1', 'X-Clau-Session': session.get()});
  } catch (e) {
    // Logged out meanwhile: half an hour unused, a restart or a new password
    if (e.status === 401 && !document.body.classList.contains('logged-out')) showLogin('You were logged out. Enter the password to go on.');
    throw e;
  }
}
let settings = null;
let nostrState = null;
// Your names (settings.names, kept on the Umbrel): what the resolver sees for
// each, and which ones are opened on Names & passkeys
const checks = {}; // name -> /api/check result, {error}, or {loading: true}
const opened = new Set();

// Before 0.5.0 the setup page remembered one name in this browser: list it
function legacyName() {
  try {
    const name = localStorage.getItem('clau:name') || '';
    localStorage.removeItem('clau:name');
    return name;
  } catch (e) {
    return '';
  }
}

function toast(message, error = false) {
  const el = document.getElementById('toast');
  el.textContent = message;
  el.className = error ? 'show error' : 'show';
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (el.className = ''), 4000);
}

function statusPill(status, text) {
  return `<span class="pill ${status}">${esc(text)}</span>`;
}

const when = iso => (iso ? new Date(iso).toLocaleString(undefined, {dateStyle: 'medium', timeStyle: 'short'}) : 'never');
const shortKey = text => (text.length > 20 ? `${text.slice(0, 12)}…${text.slice(-6)}` : text);
// A credential ID, short enough to tell passkeys apart (the test result shows the same form)
const shortId = keyId => (keyId.length > 14 ? `${keyId.slice(0, 8)}…${keyId.slice(-4)}` : keyId);

function pageHead(title, intro = '') {
  return `<header class="page-head"><h1>${esc(title)}</h1>${intro ? `<p class="muted">${intro}</p>` : ''}</header>`;
}

const needsAddress = () => `<section class="panel"><p>Set Clau’s sign-in address first, in
  <a href="#/settings">Settings</a>. Passkeys, records and the Nostr signer all depend on it.</p></section>`;

// ---------- Names & passkeys ----------

const PASSKEY_PROBLEMS = {
  inconsistent: 'Its fingerprint doesn’t match its key, so sites refuse it.',
  unreadable: 'Its key can’t be read, so sites refuse it.',
  incomplete: 'It’s missing a field (keyId, pubKey or fingerprint), so sites refuse it.',
};

// Each published passkey, with how to remove it (Clau can't edit your zone)
function passkeysView(devices) {
  return (devices.passkeys || []).map((p, i) => `<div class="record">
    <div class="record-row"><span class="label">Passkey</span><code>${esc(shortId(p.keyId) || `record ${i + 1}`)}</code>
      ${p.status === 'ok' ? statusPill('ok', 'Valid') : statusPill('fail', 'Broken')}</div>
    ${PASSKEY_PROBLEMS[p.status] ? `<p class="warn">${PASSKEY_PROBLEMS[p.status]} Remove this record.</p>` : ''}
    <details class="remove">
      <summary>Remove this passkey</summary>
      <p class="note">At your DNS host, delete the TXT record named <code>${esc(devices.relativeOwner)}</code>
        whose value contains <code>keyId=${esc(p.keyId)}</code>. Its full value:</p>
      <div class="record-row"><span class="label">Value</span><code class="value">${esc(p.value)}</code>
        <button type="button" class="copy" data-copy="${esc(p.value)}">Copy</button></div>
      <p class="note">Sites stop accepting it once the change reaches them (minutes, up to the record’s TTL).
        You can also delete the passkey from the device itself, in its password or passkey settings.</p>
    </details>
  </div>`).join('');
}

const managerPill = m => (m.error ? statusPill('fail', 'Resolver error')
  : m.status === 'ok' ? statusPill('ok', 'Published')
  : m.status === 'other' ? statusPill('warn', 'Points elsewhere')
  : statusPill('todo', 'Not published yet'));

const passkeysPill = devices => (devices.error ? statusPill('fail', 'Resolver error')
  : devices.count && devices.passkeys.some(p => p.status !== 'ok')
    ? statusPill('warn', `${devices.passkeys.filter(p => p.status === 'ok').length} of ${devices.count} valid`)
  : devices.count ? statusPill('ok', devices.count === 1 ? '1 passkey published' : `${devices.count} passkeys published`)
  : statusPill('todo', 'None yet'));

function checkView(check) {
  if (!check) return '';
  const m = check.idManager;
  const devices = check.devices;
  return `<div class="check">
    ${check.dnssec === 'unvalidated' ? `<p class="warn"><strong>Not validated with DNSSEC.</strong> The resolver
      (<code>${esc(settings.resolver)}</code>) found these records but didn’t mark them as validated, so sites that
      check DNSSEC will refuse your sign-ins. Make sure Clau asks a validating resolver such as Dit, and that
      ${esc(check.name)}’s zone is signed: its DS record on-chain must match your DNS host’s key.</p>` : ''}
    <p class="row-head"><strong>1. Where sites send you</strong> ${managerPill(m)}</p>
    ${m.error ? `<p class="error">${esc(m.error)}</p>` : ''}
    ${m.status === 'other' ? `<p class="warn">The record now says <code>${esc((m.values || []).join(' '))}</code>. Replace it with the value below.</p>` : ''}
    ${recordCard({name: m.relativeOwner, value: m.value, note: `Full name: <code>${esc(m.owner)}</code>. Publish it in ${esc(check.name)}’s zone at your DNS host.`})}
    <p class="row-head"><strong>2. Your passkey</strong> ${passkeysPill(devices)}</p>
    <p>Create it on the device that will hold it (a phone, or a computer with a security key), at the sign-in address.
      The page gives you the record to publish at <code>${esc(devices.relativeOwner)}</code>.</p>
    ${passkeysView(devices)}
    ${devices.count > 1 ? '<p class="note">To tell which passkey is on which device, run a test sign-in from that device: the result shows the passkey it used.</p>' : ''}
    <div class="actions"><a class="button primary" href="https://${esc(settings.hostname)}/#/register?name=${encodeURIComponent(check.name)}" target="_blank" rel="noopener">Add a passkey</a></div>
    <p class="row-head"><strong>3. Try it</strong></p>
    <p>Signs in the way a site would, then checks the result with the records above. Version 1 ties each
      signature to the site that asked; test version 0 too if you sign in at sites built on the original
      handshake-login library.</p>
    <div class="actions"><button type="button" data-test="1" data-name="${esc(check.name)}">Test a sign-in</button>
      <button type="button" data-test="0" data-name="${esc(check.name)}">Test version 0</button></div>
  </div>`;
}

// One pill for a name: is it ready to sign in with?
function namePill(check) {
  if (!check || check.loading) return statusPill('todo', 'Checking…');
  if (check.error) return statusPill('fail', 'Can’t check');
  const m = check.idManager;
  const d = check.devices;
  if (m.error || d.error) return statusPill('fail', 'Resolver error');
  if (m.status === 'other') return statusPill('warn', 'Points elsewhere');
  const valid = (d.passkeys || []).filter(p => p.status === 'ok').length;
  if (m.status === 'ok' && valid) {
    return d.count > valid ? statusPill('warn', `Ready · ${d.count - valid} broken`) : statusPill('ok', valid === 1 ? 'Ready · 1 passkey' : `Ready · ${valid} passkeys`);
  }
  if (m.status === 'ok') return statusPill('todo', 'Needs a passkey');
  return statusPill('todo', valid ? 'Needs its _idmanager record' : 'Not set up');
}

const names = () => (settings && Array.isArray(settings.names) ? settings.names : []);

function namesPage() {
  if (!settings.hostname) return pageHead('Names & passkeys') + needsAddress();
  const list = names();
  return `${pageHead('Names & passkeys', 'The records each Handshake name needs to sign in with Clau, its passkeys, and a test sign-in. Every name uses the same sign-in address.')}
    <section class="panel">
      <form id="add-name" class="stack" novalidate>
        <label for="name">Add a name</label>
        <div class="row"><input id="name" placeholder="galetaire" autocomplete="off" spellcheck="false">
          <button type="submit" class="primary">Add</button></div>
      </form>
    </section>
    ${list.length ? `<div class="names">${list.map(name => {
      const check = checks[name];
      const ready = check && !check.loading && !check.error;
      return `<details class="panel name-item" data-name="${esc(name)}"${opened.has(name) ? ' open' : ''}>
        <summary><span class="name">${esc(name)}</span> ${namePill(check)}
          ${ready && check.dnssec === 'unvalidated' ? statusPill('warn', 'No DNSSEC') : ''}</summary>
        ${check && check.error ? `<p class="error">${esc(check.error)}</p>` : ''}
        ${ready ? checkView(check) : ''}
        <div class="actions name-actions"><button type="button" data-recheck="${esc(name)}">Check again</button>
          <button type="button" data-forget="${esc(name)}">Remove from the list</button></div>
      </details>`;
    }).join('')}</div>`
      : '<section class="panel"><p class="muted">No names yet. Add the Handshake names you want to sign in with.</p></section>'}`;
}

async function checkName(name) {
  try {
    checks[name] = await api('POST', '/api/check', {name});
  } catch (e) {
    checks[name] = {error: e.message};
  }
  return checks[name];
}

// Check every listed name (in parallel), re-rendering as each answers
async function checkAll() {
  await Promise.all(names().map(async name => {
    checks[name] = {loading: true};
    await checkName(name);
    if (['names', 'overview'].includes(currentPage().nav)) render();
  }));
}

function bindNames() {
  const form = document.getElementById('add-name');
  if (form) {
    form.onsubmit = async event => {
      event.preventDefault();
      const button = form.querySelector('button');
      button.disabled = true;
      try {
        settings = await api('POST', '/api/names', {name: document.getElementById('name').value});
        const name = Clau.cleanName(document.getElementById('name').value);
        opened.add(name);
        checks[name] = {loading: true};
        render();
        await checkName(name);
        render();
      } catch (e) {
        toast(e.message, true);
        button.disabled = false;
      }
    };
  }
  for (const item of app.querySelectorAll('details.name-item')) {
    item.ontoggle = () => (item.open ? opened.add(item.dataset.name) : opened.delete(item.dataset.name));
  }
  for (const button of app.querySelectorAll('[data-recheck]')) {
    button.onclick = async () => {
      button.disabled = true;
      await checkName(button.dataset.recheck);
      render();
    };
  }
  for (const button of app.querySelectorAll('[data-forget]')) {
    button.onclick = async () => {
      const name = button.dataset.forget;
      if (!confirm(`Remove ${name} from this list? Its records and passkeys stay as they are, and it can still sign in.`)) return;
      try {
        settings = await api('POST', '/api/names/remove', {name});
        delete checks[name];
        opened.delete(name);
        render();
      } catch (e) {
        toast(e.message, true);
      }
    };
  }
  for (const test of app.querySelectorAll('[data-test]')) {
    test.onclick = async () => {
      // Open the window first, in the click, so popup blockers allow it
      const win = window.open('about:blank', '_blank');
      try {
        const {url} = await api('POST', '/api/test', {name: test.dataset.name, version: Number(test.dataset.test)});
        if (win) win.location = url;
        else location.href = url;
      } catch (e) {
        if (win) win.close();
        toast(e.message, true);
      }
    };
  }
}

// ---------- Nostr ----------

function keyForms(replacing) {
  return `<div class="actions"><button type="button" class="${replacing ? '' : 'primary'}" data-nostr="generate">Generate a new key</button></div>
    <form id="nostr-import" class="stack" novalidate>
      <label for="nsec">Or import your key</label>
      <span class="hint">Your nsec, from the Nostr app or signer that holds it now. Keep using the same identity and followers.</span>
      <div class="row"><input id="nsec" type="password" autocomplete="off" spellcheck="false" placeholder="nsec1…">
        <button type="submit">Import</button></div>
    </form>`;
}

// short: under the "Your name's Nostr record" heading; otherwise said in full (overview)
const recordPill = (r, short = true) => (!r ? statusPill('todo', 'Set a name')
  : r.error ? statusPill('fail', 'Resolver error')
  : r.status === 'ok' ? statusPill('ok', short ? 'Published' : 'Record published')
  : r.status === 'other' ? statusPill('warn', short ? 'Names another key' : 'Record names another key')
  : statusPill('todo', short ? 'Not published' : 'Record not published'));

// All the key's names at once: are their _nostr records published?
const recordsPill = records => {
  const ok = records.filter(r => r.status === 'ok').length;
  if (records.some(r => r.error)) return statusPill('fail', 'Resolver error');
  if (ok === records.length) return statusPill('ok', ok === 1 ? 'Record published' : `${ok} records published`);
  if (ok) return statusPill('warn', `${ok} of ${records.length} records published`);
  return statusPill('todo', records.length === 1 ? 'Record not published' : 'Records not published');
};

const relaysPill = n => {
  const open = n.relayStatus.filter(r => r.status === 'open').length;
  return statusPill(open === n.relayStatus.length && open ? 'ok' : open ? 'warn' : 'fail', `${open} of ${n.relayStatus.length} relays connected`);
};

// The apps connected through a relay, by the names shown on this page
const relayApps = (n, relay) => relay.usedBy.map(pubkey => {
  const c = n.connections.find(x => x.pubkey === pubkey);
  return (c && (c.label || c.name)) || `Unnamed app (${shortKey(pubkey)})`;
});

function nostrPage(n) {
  const head = pageHead('Nostr', 'Clau keeps your Nostr key and signs for the Nostr apps you approve with your passkey (NIP-46, a “bunker”). The key never leaves this Umbrel.');
  if (!settings.hostname) return head + needsAddress();
  if (!n) return `${head}<section class="panel"><p class="error">Couldn’t load the signer. Reload the page.</p></section>`;
  if (!n.hasKey) {
    return `${head}<div id="nostr" class="page-body"><section class="panel">
      <h2>Add your key</h2>
      <p>Clau keeps it encrypted with your password. Apps never see it: they ask Clau to sign.</p>
      ${keyForms(false)}
    </section></div>`;
  }
  const suggestions = names().filter(name => !n.names.includes(name));
  return `${head}<div id="nostr" class="page-body">
    <section class="panel">
      <h2>Key</h2>
      <div class="record"><div class="record-row"><span class="label">npub</span><code class="value">${esc(n.npub)}</code>
        <button type="button" class="copy" data-copy="${esc(n.npub)}">Copy</button></div></div>
      <form id="nostr-settings" class="stack" novalidate>
        <label for="nostr-relays">Relays</label>
        <span class="hint">Where apps reach the signer. One per line.</span>
        <textarea id="nostr-relays" rows="3" spellcheck="false">${esc(n.relays.join('\n'))}</textarea>
        <div class="actions"><button type="submit" class="primary">Save</button></div>
      </form>
      ${n.relayStatus.length ? `<ul class="relays">${n.relayStatus.map(relay => `<li><code>${esc(relay.url)}</code>
        ${relay.status === 'open' ? statusPill('ok', 'Connected') : relay.status === 'connecting' ? statusPill('todo', 'Connecting')
          : statusPill('warn', 'Retrying')}${relay.error ? ` <span class="note">${esc(relay.error)}</span>` : ''}
        ${relay.listed ? '' : `<span class="note">Not in your list. Kept for ${esc(relayApps(n, relay).join(', '))}, connected through it.</span>
          <button type="button" data-drop-relay="${esc(relay.url)}">Stop using it</button>`}</li>`).join('')}</ul>` : ''}
    </section>

    <section class="panel">
      <h2 class="row-head flush">Names ${n.names.length ? recordsPill(n.records) : statusPill('todo', 'None yet')}</h2>
      <p class="hint">The Handshake names that show this key: one Nostr identity, found under each of them. Each name needs
        its own <code>_nostr</code> record, and an app can be approved with the passkey of any of them.</p>
      ${n.records.map(r => `<div class="record">
        <div class="record-row"><span class="label">Name</span><span class="name-head"><strong class="name">${esc(r.name)}</strong> ${recordPill(r)}</span>
          <button type="button" data-nostr-forget="${esc(r.name)}">Remove</button></div>
        ${r.error ? `<p class="error">${esc(r.error)}</p>` : ''}
        ${r.status === 'other' ? `<p class="warn">The record now names another key (<code>${esc(r.found.map(shortKey).join(', '))}</code>).
          Replace it with this one, or import that key instead.</p>` : ''}
        ${r.status === 'ok' ? '' : `<p class="note">Publish it so Handshake-aware apps can check that <strong>${esc(r.name)}</strong> is this key
          (NIP-05 identifier <code>${esc(r.name)}</code>). With Castell, add this npub in the site’s <em>Nostr identities</em> card instead:
          it publishes the same record and NIP-05’s nostr.json.</p>
          ${recordCard({name: r.relativeOwner, value: r.value, note: `Full name: <code>${esc(r.owner)}</code>`})}`}
      </div>`).join('')}
      <form id="nostr-add-name" class="stack" novalidate>
        <label for="nostr-name">Add a name</label>
        <div class="row"><input id="nostr-name" list="nostr-name-options" placeholder="${esc(suggestions[0] || 'galetaire')}" autocomplete="off" spellcheck="false">
          <button type="submit"${n.names.length ? '' : ' class="primary"'}>Add</button></div>
        <datalist id="nostr-name-options">${suggestions.map(name => `<option value="${esc(name)}">`).join('')}</datalist>
      </form>
    </section>

    <section class="panel">
      <h2 class="row-head flush">Apps ${statusPill(n.connections.length ? 'ok' : 'todo', n.connections.length === 1 ? '1 connected' : `${n.connections.length} connected`)}</h2>
      ${n.names.length && n.origin ? `<p>To connect an app, open <a href="${esc(n.origin)}/#/nostr" target="_blank" rel="noopener">${esc(n.origin.replace(/^https?:\/\//, ''))}/#/nostr</a>
        on a device with your passkey, then create a <code>bunker://</code> link or paste the app’s <code>nostrconnect://</code> link.
        Approving needs your passkey, so it happens there rather than here.</p>`
        : '<p class="muted">Add a name for the key above first.</p>'}
      ${n.connections.map(c => `<div class="record">
        <div class="record-row"><span class="label">App</span><span class="app-name" data-app="${esc(c.pubkey)}"><strong>${esc(c.label || c.name || 'Unnamed app')}</strong>${c.url ? ` · <a href="${esc(c.url)}" target="_blank" rel="noopener noreferrer">${esc(c.url.replace(/^https?:\/\//, ''))}</a>` : ''}
            ${c.label && c.name && c.label !== c.name ? `<span class="note">(it calls itself ${esc(c.name)})</span>` : ''}</span>
          <span class="app-buttons"><button type="button" data-rename-app="${esc(c.pubkey)}">Rename</button>
            <button type="button" data-remove-app="${esc(c.pubkey)}">Remove</button></span></div>
        <p class="note">Connected ${esc(when(c.createdAt))} through ${esc(c.how || 'a link')}${c.approvedWith ? `, approved with passkey <code>${esc(shortId(c.approvedWith))}</code>` : ''}.
          Last used ${esc(when(c.lastUsed))}, ${esc(String(c.requests || 0))} ${c.requests === 1 ? 'request' : 'requests'}. App key <code>${esc(shortKey(c.pubkey))}</code>.</p>
      </div>`).join('')}
      ${n.activity.length ? `<details class="remove"><summary>Recent activity</summary><ul class="activity">${n.activity.map(a => `<li>
        <span class="note">${esc(when(a.at))}</span> ${esc(a.app)}: <code>${esc(a.method)}</code>${a.detail ? ` ${esc(a.detail)}` : ''}</li>`).join('')}</ul></details>` : ''}
    </section>

    <section class="panel">
      <h2>Back up, replace or remove the key</h2>
      <p class="note">Your nsec controls your Nostr identity. Anyone who has it can post as you, forever.
        Save it outside this Umbrel: if you forget Clau’s password, it’s the only way to get your identity back.</p>
      <div class="actions"><button type="button" data-nostr="export">Show the nsec</button>
        <button type="button" data-nostr="remove">Remove the key from Clau</button></div>
      <div id="nostr-export"></div>
      <details class="remove">
        <summary>Replace the key</summary>
        <p class="note">Replacing the key disconnects every app.</p>
        ${keyForms(true)}
      </details>
    </section>
  </div>`;
}

async function nostrAction(request, message) {
  try {
    nostrState = await request();
    render();
    if (message) toast(message);
  } catch (e) {
    toast(e.message, true);
  }
}

function bindNostr() {
  const panel = document.getElementById('nostr');
  if (!panel) return;
  for (const button of panel.querySelectorAll('[data-nostr="generate"]')) {
    button.onclick = () => {
      if (nostrState.hasKey && !confirm('Replace your Nostr key with a new one? Apps are disconnected, and the old key is gone from Clau unless you backed it up.')) return;
      nostrAction(() => api('POST', '/api/nostr/key', {generate: true}), 'New key created. Save its nsec now.').then(() => {
        const show = document.querySelector('[data-nostr="export"]');
        if (show) show.click();
        document.getElementById('nostr-export')?.scrollIntoView({block: 'center'});
      });
    };
  }
  for (const form of panel.querySelectorAll('#nostr-import')) {
    form.onsubmit = event => {
      event.preventDefault();
      if (nostrState.hasKey && !confirm('Replace your Nostr key with this one? Apps are disconnected.')) return;
      nostrAction(() => api('POST', '/api/nostr/key', {nsec: form.querySelector('#nsec').value}), 'Key imported.');
    };
  }
  const settingsForm = document.getElementById('nostr-settings');
  if (settingsForm) {
    settingsForm.onsubmit = event => {
      event.preventDefault();
      nostrAction(() => api('PUT', '/api/nostr', {
        relays: document.getElementById('nostr-relays').value.split(/\s+/).filter(Boolean),
      }), 'Saved.');
    };
  }
  for (const button of panel.querySelectorAll('[data-drop-relay]')) {
    button.onclick = () => {
      const relay = nostrState.relayStatus.find(r => r.url === button.dataset.dropRelay);
      if (!confirm(`Stop using ${relay.url}? It’s kept for: ${relayApps(nostrState, relay).join(', ')}. An app that knows none of your other relays stops working until you connect it again with a new link.`)) return;
      nostrAction(() => api('POST', '/api/nostr/relays/drop', {url: relay.url}), 'Relay dropped.');
    };
  }
  const addName = document.getElementById('nostr-add-name');
  if (addName) {
    addName.onsubmit = event => {
      event.preventDefault();
      const name = Clau.cleanName(document.getElementById('nostr-name').value);
      if (!name) return;
      nostrAction(() => api('PUT', '/api/nostr', {names: [...nostrState.names, name]}), `${name} added. Publish its record.`);
    };
  }
  for (const button of panel.querySelectorAll('[data-nostr-forget]')) {
    button.onclick = () => {
      const name = button.dataset.nostrForget;
      if (!confirm(`Remove ${name} from this key? Apps stay connected, but you can no longer approve new ones with ${name}’s passkey. Its _nostr record stays in your zone until you delete it.`)) return;
      nostrAction(() => api('PUT', '/api/nostr', {names: nostrState.names.filter(x => x !== name)}), `${name} removed.`);
    };
  }
  const exportButton = panel.querySelector('[data-nostr="export"]');
  if (exportButton) {
    exportButton.onclick = async () => {
      const {nsec} = await api('POST', '/api/nostr/key/export');
      document.getElementById('nostr-export').innerHTML = `<div class="record"><div class="record-row"><span class="label">nsec</span>
        <code class="value">${esc(nsec)}</code><button type="button" class="copy" data-copy="${esc(nsec)}">Copy</button></div></div>`;
      bindCopy(document.getElementById('nostr-export'));
    };
  }
  const removeButton = panel.querySelector('[data-nostr="remove"]');
  if (removeButton) {
    removeButton.onclick = () => {
      if (!confirm('Remove your Nostr key from Clau? Apps are disconnected, and the key is gone unless you backed it up. This can’t be undone.')) return;
      nostrAction(() => api('POST', '/api/nostr/key/remove'), 'Key removed.');
    };
  }
  // Rename in place: the name becomes a text field until saved or cancelled
  for (const button of panel.querySelectorAll('[data-rename-app]')) {
    button.onclick = () => {
      const pubkey = button.dataset.renameApp;
      const c = nostrState.connections.find(x => x.pubkey === pubkey);
      const slot = panel.querySelector(`.app-name[data-app="${CSS.escape(pubkey)}"]`);
      if (!c || !slot) return;
      button.disabled = true;
      slot.innerHTML = `<form class="rename row" novalidate>
        <input aria-label="Name for this app" maxlength="80" value="${esc(c.label || c.name || '')}" placeholder="${esc(c.name || 'e.g. Amethyst on my phone')}" spellcheck="false">
        <button type="submit" class="primary">Save</button><button type="button" data-cancel>Cancel</button></form>
        ${c.name ? `<span class="note">Leave it empty to show the name the app sent, ${esc(c.name)}.</span>` : ''}`;
      const form = slot.querySelector('form');
      const input = form.querySelector('input');
      input.focus();
      input.select();
      form.querySelector('[data-cancel]').onclick = () => render();
      input.onkeydown = event => {
        if (event.key === 'Escape') render();
      };
      form.onsubmit = event => {
        event.preventDefault();
        nostrAction(() => api('POST', '/api/nostr/connections/rename', {pubkey, label: input.value}), 'Renamed.');
      };
    };
  }
  for (const button of panel.querySelectorAll('[data-remove-app]')) {
    button.onclick = () => nostrAction(() => api('POST', '/api/nostr/connections/remove', {pubkey: button.dataset.removeApp}), 'App removed.');
  }
}

// ---------- login ----------

// Leaves nothing of the setup page behind on the screen
async function showLogin(message = '') {
  session.set('');
  document.body.classList.add('logged-out');
  settings = null;
  nostrState = null;
  for (const name of Object.keys(checks)) delete checks[name];
  document.title = 'Clau';
  let status;
  try {
    status = await api('GET', '/api/login');
  } catch (e) {
    app.innerHTML = `<section class="panel login-panel"><p class="error">${esc(e.message)}</p></section>`;
    return;
  }
  const first = status.needsPassword;
  app.innerHTML = `<section class="panel login-panel">
    <img src="/assets/icon.png" alt="" width="56" height="56">
    <h1>${first ? 'Choose a password for Clau' : 'Log in to Clau'}</h1>
    ${message ? `<p class="muted">${esc(message)}</p>` : ''}
    ${first ? `<p>It opens this page and encrypts your Nostr key. At least 12 characters: four or five random words work well.
      Use one you don’t use elsewhere.</p>
      <p class="warn"><strong>It can’t be recovered.</strong> Keep it in your password manager.</p>` : ''}
    ${status.locked ? '<p>Clau has restarted, so its Nostr key is locked. Your Nostr apps can sign again once you log in.</p>' : ''}
    <form id="login" class="stack" novalidate>
      <input type="text" name="username" autocomplete="username" value="Clau" hidden>
      <label for="login-password">Password</label>
      <input id="login-password" type="password" autocomplete="${first ? 'new-password' : 'current-password'}">
      ${first ? '<label for="login-again">Password again</label><input id="login-again" type="password" autocomplete="new-password">' : ''}
      <div class="actions"><button type="submit" class="primary">${first ? 'Save and continue' : 'Log in'}</button></div>
    </form>
    <div id="login-error"></div>
    ${first ? '' : `<details class="remove"><summary>Forgot it?</summary>
      <p class="note">It can’t be recovered or reset. To start over, uninstall Clau from your Umbrel and install it again.
        That deletes the Nostr key kept here, so do it only if you have your nsec saved.</p>
      <p class="note">Then use the same sign-in address, so your passkeys and records keep working, import your nsec,
        and connect your Nostr apps again.</p></details>`}
  </section>`;
  const password = document.getElementById('login-password');
  password.focus();
  document.getElementById('login').onsubmit = async event => {
    event.preventDefault();
    const button = event.target.querySelector('button');
    const error = document.getElementById('login-error');
    button.disabled = true;
    error.innerHTML = '';
    try {
      if (first && password.value !== document.getElementById('login-again').value) throw new Error('The two passwords are different.');
      const result = await api('POST', first ? '/api/login/create' : '/api/login', {password: password.value});
      session.set(result.session);
    } catch (e) {
      button.disabled = false;
      error.innerHTML = `<p class="error">${esc(e.message)}</p>`;
      return;
    }
    // The records' lookups can take a few seconds
    app.innerHTML = '<p class="muted login-panel">Loading…</p>';
    await start().catch(e => showLogin(e.message));
  };
}

// Logged in, but the Nostr key isn't encrypted yet (coming from an older
// version): save the nsec first, since the password can't be recovered
async function showProtect({hasKey, weak}) {
  document.title = 'Clau';
  const {nsec} = hasKey ? await api('POST', '/api/nostr/key/export') : {};
  app.innerHTML = `<section class="panel login-panel">
    <h1>${hasKey ? 'Encrypt your Nostr key' : 'Choose a longer password'}</h1>
    <p>Clau’s password now also encrypts your Nostr key, so a copy of the Umbrel’s files isn’t enough to steal it.</p>
    <ul>
      <li><strong>The password can’t be recovered or reset.</strong> If you forget it, only your nsec brings your Nostr identity back.</li>
      <li>After Clau or the Umbrel restarts, your Nostr apps can’t sign until you log in here. Signing in to sites keeps working.</li>
    </ul>
    <form id="protect" class="stack" novalidate>
      <input type="text" name="username" autocomplete="username" value="Clau" hidden>
      ${hasKey ? `<div class="record"><div class="record-row"><span class="label">nsec</span><code class="value">${esc(nsec)}</code>
          <button type="button" class="copy" data-copy="${esc(nsec)}">Copy</button></div></div>
        <p class="note">Save it outside this Umbrel, ideally in your password manager. Anyone who has it can post as you.</p>
        <label class="tick"><input type="checkbox" id="protect-saved"> I’ve saved my nsec</label>` : ''}
      <label for="protect-now">${weak ? 'Current password' : 'Your password, once more'}</label>
      <input id="protect-now" type="password" autocomplete="current-password">
      ${weak ? `<label for="protect-new">New password</label>
        <span class="hint">Yours is too short to encrypt with. At least 12 characters: four or five random words work well.</span>
        <input id="protect-new" type="password" autocomplete="new-password">
        <label for="protect-again">New password again</label><input id="protect-again" type="password" autocomplete="new-password">` : ''}
      <div class="actions"><button type="submit" class="primary">${hasKey ? 'Encrypt the key' : 'Save and continue'}</button></div>
    </form>
    <div id="protect-error"></div>
  </section>`;
  bindCopy(app);
  document.getElementById('protect').onsubmit = async event => {
    event.preventDefault();
    const value = id => document.getElementById(id).value;
    const button = event.target.querySelector('[type="submit"]');
    const error = document.getElementById('protect-error');
    button.disabled = true;
    error.innerHTML = '';
    try {
      if (hasKey && !document.getElementById('protect-saved').checked) throw new Error('Save your nsec first, then tick the box.');
      if (weak && value('protect-new') !== value('protect-again')) throw new Error('The two new passwords are different.');
      const password = value('protect-now');
      const result = await api('POST', '/api/login/change', {password, newPassword: weak ? value('protect-new') : password});
      session.set(result.session);
    } catch (e) {
      button.disabled = false;
      error.innerHTML = `<p class="error">${esc(e.message)}</p>`;
      return;
    }
    app.innerHTML = '<p class="muted login-panel">Loading…</p>';
    await start().then(() => toast('Your Nostr key is encrypted.')).catch(e => showLogin(e.message));
  };
}

document.getElementById('logout').onclick = async () => {
  await api('POST', '/api/logout').catch(() => {});
  setMenu(false);
  showLogin();
};

function passwordPanel() {
  return `<section class="panel">
    <h2>Clau’s password</h2>
    <p>Asked for when you open this page, and after half an hour without using it. Your sign-in pages don’t ask for it: they use your passkeys.</p>
    <p>It also encrypts your Nostr key. After Clau or the Umbrel restarts, your Nostr apps can’t sign until you log in here.
      <strong>It can’t be recovered:</strong> keep it in your password manager, and your nsec too.</p>
    <form id="password" class="stack" novalidate>
      <input type="text" name="username" autocomplete="username" value="Clau" hidden>
      <label for="password-now">Current password</label>
      <input id="password-now" type="password" autocomplete="current-password">
      <label for="password-new">New password</label>
      <input id="password-new" type="password" autocomplete="new-password">
      <label for="password-again">New password again</label>
      <input id="password-again" type="password" autocomplete="new-password">
      <div class="actions"><button type="submit">Change password</button></div>
    </form>
  </section>`;
}

function bindPassword() {
  const form = document.getElementById('password');
  form.onsubmit = async event => {
    event.preventDefault();
    const value = id => document.getElementById(id).value;
    if (value('password-new') !== value('password-again')) return toast('The two new passwords are different.', true);
    try {
      const result = await api('POST', '/api/login/change', {password: value('password-now'), newPassword: value('password-new')});
      session.set(result.session);
      form.reset();
      toast('Password changed. Any other open Clau page was logged out.');
    } catch (e) {
      toast(e.message, true);
    }
  };
}

// ---------- Settings ----------

function settingsPage() {
  const s = settings;
  return `${pageHead('Settings')}
    <section class="panel">
      <h2>Sign-in address</h2>
      <p>Sites send you to this HTTPS address to sign in. Use a name under one of yours, such as
        <code>id.galetaire</code>. <strong>Choose it once:</strong> every passkey and record is tied to it.</p>
      <form id="settings" class="stack" novalidate>
        <label for="hostname">Hostname</label>
        <div class="row"><span class="prefix">https://</span><input id="hostname" value="${esc(s.hostname)}" placeholder="id.galetaire" autocomplete="off" spellcheck="false"></div>
        <label for="resolver">Handshake resolver</label>
        <span class="hint">Where Clau looks up your records. The default is Dit on this Umbrel.</span>
        <input id="resolver" value="${esc(s.resolver)}" autocomplete="off" spellcheck="false">
        <div class="actions"><button type="submit" class="primary">Save</button></div>
      </form>
    </section>

    ${s.hostname ? `<section class="panel">
      <h2>Publish the sign-in pages</h2>
      <ol>
        <li>In <strong>Castell</strong>, add the site <code>${esc(s.hostname)}</code> and point it at another app:
          <code>&lt;your Umbrel’s LAN address&gt;:${s.hostPort}</code>.</li>
        <li>Publish the A and TLSA records Castell gives you for <code>${esc(s.hostname)}</code>.</li>
        <li>Make sure each device you sign in from trusts DANE sites: Dit’s DANE proxy, or Fingertip on a computer.</li>
        <li>Open <a href="https://${esc(s.hostname)}/" target="_blank" rel="noopener">https://${esc(s.hostname)}</a>. It should load without a certificate warning.</li>
      </ol>
    </section>` : ''}

    ${passwordPanel()}`;
}

function bindSettings() {
  bindPassword();
  const form = document.getElementById('settings');
  if (!form) return;
  form.onsubmit = async event => {
    event.preventDefault();
    const hostname = document.getElementById('hostname').value;
    const first = !settings.hostname;
    if (settings.hostname && Clau.cleanName(hostname).replace(/^https?:\/\//, '') !== settings.hostname &&
        !confirm('Passkeys and records made for the old address stop working. Change it anyway?')) return;
    try {
      settings = await api('PUT', '/api/settings', {hostname, resolver: document.getElementById('resolver').value});
      // Records depend on the address: check every name again
      for (const name of Object.keys(checks)) delete checks[name];
      render();
      checkAll();
      toast(first && settings.hostname ? 'Saved. Now publish the sign-in pages, then check your name.' : 'Saved.');
    } catch (e) {
      toast(e.message, true);
    }
  };
}

// ---------- Overview ----------

function overviewPage() {
  const s = settings;
  const n = nostrState;
  const list = names();
  const SHOWN = 6;
  return `${pageHead('Overview', 'Clau signs you in with your Handshake name, and signs for your Nostr apps. Both use your passkey.')}
    <div class="tiles">
      <a class="tile" href="#/settings">
        <span class="tile-label">Sign-in address</span>
        ${s.hostname ? `<strong class="name">${esc(s.hostname)}</strong>${statusPill('ok', 'Set')}`
          : `<strong>Not set</strong>${statusPill('todo', 'Start here')}`}
        <span class="note">Where sites send you to sign in.</span>
      </a>
      <a class="tile" href="#/names">
        <span class="tile-label">${list.length > 1 ? 'Names' : 'Name'}</span>
        ${!s.hostname ? `<strong>—</strong><span class="note">Set the sign-in address first.</span>`
          : !list.length ? `<strong>No names yet</strong>${statusPill('todo', 'Add one')}<span class="note">Its records and passkeys.</span>`
          : `<ul class="tile-names">${list.slice(0, SHOWN).map(name => `<li><span class="name">${esc(name)}</span>
              ${namePill(checks[name])}${checks[name] && checks[name].dnssec === 'unvalidated' ? statusPill('warn', 'No DNSSEC') : ''}</li>`).join('')}</ul>
            ${list.length > SHOWN ? `<span class="note">and ${list.length - SHOWN} more</span>` : ''}`}
      </a>
      <a class="tile" href="#/nostr">
        <span class="tile-label">Nostr signer</span>
        ${!n || !n.hasKey ? `<strong>Off</strong>${statusPill('todo', 'No key')}<span class="note">Keep your Nostr key here and sign with your passkey.</span>`
          : `<strong class="name">${esc(shortKey(n.npub))}</strong>
            <span class="tile-pills">${n.relayStatus.length ? relaysPill(n) : ''}
              ${statusPill(n.connections.length ? 'ok' : 'todo', n.connections.length === 1 ? '1 app' : `${n.connections.length} apps`)}
              ${n.names.length ? recordsPill(n.records) : statusPill('todo', 'Add a name')}</span>`}
      </a>
    </div>`;
}

// ---------- shell ----------

const PAGES = {
  '': {nav: 'overview', title: 'Overview', html: overviewPage},
  names: {nav: 'names', title: 'Names & passkeys', html: namesPage, bind: bindNames},
  nostr: {nav: 'nostr', title: 'Nostr', html: () => nostrPage(nostrState), bind: bindNostr},
  settings: {nav: 'settings', title: 'Settings', html: settingsPage, bind: bindSettings},
};
const currentPage = () => PAGES[location.hash.replace(/^#\/?/, '').split('?')[0]] || PAGES[''];

function sideStatus() {
  const el = document.getElementById('side-status');
  if (!el) return;
  const n = nostrState;
  el.innerHTML = `<span class="dot ${settings.hostname ? 'ok' : 'todo'}"></span>
    <span><strong>${esc(settings.hostname || 'No address yet')}</strong>
    <span class="detail">${n && n.hasKey ? `Nostr signer on · ${n.connections.length} ${n.connections.length === 1 ? 'app' : 'apps'}` : 'Nostr signer off'}</span></span>`;
}

function render() {
  if (document.body.classList.contains('logged-out')) return; // meanwhile
  const page = currentPage();
  app.innerHTML = page.html();
  document.title = `${page.title} · Clau`;
  for (const link of document.querySelectorAll('[data-nav]')) {
    if (link.dataset.nav === page.nav) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  sideStatus();
  bindCopy(app);
  if (page.bind) page.bind();
}

// Phone layout: the sidebar opens from the menu button and closes on navigation
const side = document.getElementById('side');
const menuButton = document.getElementById('menu-button');
function setMenu(open) {
  side.classList.toggle('open', open);
  menuButton.setAttribute('aria-expanded', String(open));
}
menuButton.onclick = () => setMenu(!side.classList.contains('open'));

window.addEventListener('hashchange', async () => {
  setMenu(false);
  if (document.body.classList.contains('logged-out')) return;
  // Fresh numbers for the overview and the signer
  if (currentPage().nav === 'nostr' || currentPage().nav === 'overview') {
    nostrState = await api('GET', '/api/nostr').catch(() => nostrState);
    // It may have answered that the session is over
    if (document.body.classList.contains('logged-out')) return;
  }
  render();
  window.scrollTo(0, 0);
  app.focus({preventScroll: true});
});

// After logging in, or on loading the page with a session
async function start() {
  try {
    const status = await api('GET', '/api/login');
    if (!status.loggedIn) return showLogin('You were logged out. Enter the password to go on.');
    if (status.unprotected) return await showProtect(status.unprotected);
    [settings, nostrState] = await Promise.all([api('GET', '/api/settings'), api('GET', '/api/nostr').catch(() => null)]);
    // New install: start with the address
    if (!settings.hostname && !location.hash) history.replaceState(null, '', '#/settings');
    // The one name an older version remembered in this browser joins the list
    const legacy = legacyName();
    if (legacy && !names().includes(legacy)) settings = await api('POST', '/api/names', {name: legacy}).catch(() => settings);
    document.body.classList.remove('logged-out');
    render();
    if (settings.hostname) await checkAll();
  } catch (e) {
    if (!document.body.classList.contains('logged-out')) app.innerHTML = `<p class="error">${esc(e.message)}</p>`;
    else throw e;
  }
}

(async () => {
  if (!session.get()) return showLogin();
  // An expired session goes back to the login; anything else is shown there
  await start().catch(e => showLogin(e.status === 401 ? '' : e.message));
})();
