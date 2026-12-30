'use strict';

// Clau's setup page, behind the Umbrel login: a sidebar with four sections,
// each at its own address (#/, #/names, #/nostr, #/settings). It runs over
// plain HTTP, so it can't use passkeys itself: it links to the sign-in pages'
// HTTPS address for that.
const {esc, recordCard, bindCopy} = Clau;
const app = document.getElementById('app');
const api = (method, url, body) => Clau.api(method, url, body, {'X-Clau': '1'});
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

// ---------- confirmations ----------
//
// With the Nostr key protected, some changes answer {confirm: {id, url, title}}
// instead of being made: a passkey or the key's password confirms them on
// Clau's HTTPS pages, on this device or another. This page waits, then shows
// the new state.

// Runs request() and resolves to its result, or, if it had to be confirmed, to
// {confirmed: true}, or to null if it was cancelled or expired.
// asks: a confirmation is expected, so open its window in the click itself
async function withProof(request, asks) {
  const win = asks ? window.open('about:blank', '_blank') : null;
  let result;
  try {
    result = await request();
  } catch (e) {
    if (win) win.close();
    throw e;
  }
  if (!result.confirm) {
    if (win) win.close();
    return result;
  }
  const {id, url, title, here} = result.confirm;
  if (win) win.location = url;
  const dialog = document.getElementById('confirm');
  dialog.dataset.id = id;
  dialog.innerHTML = `<h2>${esc(title)}</h2>
    <p>Continue on Clau’s sign-in page${win ? ', which just opened' : ''}. This page carries on by itself.</p>
    <p class="note">To use another device, such as the phone with your passkey, open this link there within 10 minutes:</p>
    <div class="record"><div class="record-row"><span class="label">Link</span><code class="value">${esc(url)}</code>
      <button type="button" class="copy" data-copy="${esc(url)}">Copy</button></div></div>
    ${here ? `<details class="remove"><summary>Does that page not open?</summary>
      <form id="confirm-here" class="stack" novalidate>
        <label for="confirm-password">The key’s password</label>
        <span class="hint">Only for when the sign-in page is broken: from this page, the password crosses your network unencrypted.</span>
        <div class="row"><input id="confirm-password" type="password" autocomplete="off"><button type="submit">Continue</button></div>
        <p class="error" id="confirm-here-error" hidden></p>
      </form></details>` : ''}
    <div class="actions"><a class="button primary" href="${esc(url)}" target="_blank" rel="noopener">Open the page</a>
      <button type="button" id="confirm-cancel">Cancel</button></div>`;
  bindCopy(dialog);
  // Cancel or Escape ends the wait at once. (Not the dialog's close event: it
  // comes late while the tab is hidden, and could end the next request instead)
  const cancelled = new Promise(resolve => {
    const cancel = () => {
      dialog.close();
      api('POST', '/api/confirm/cancel', {id}).catch(() => {});
      resolve({state: 'denied'});
    };
    document.getElementById('confirm-cancel').onclick = cancel;
    dialog.oncancel = event => {
      event.preventDefault();
      cancel();
    };
  });
  const form = document.getElementById('confirm-here');
  if (form) {
    form.onsubmit = async event => {
      event.preventDefault();
      const button = form.querySelector('button');
      const error = document.getElementById('confirm-here-error');
      button.disabled = true;
      error.hidden = true;
      try {
        const answer = await api('POST', '/api/confirm', {id, password: document.getElementById('confirm-password').value});
        if (!answer.ok) throw new Error(answer.reason);
      } catch (e) {
        error.textContent = e.message;
        error.hidden = false;
      }
      button.disabled = false;
    };
  }
  dialog.showModal();
  let state = {state: 'pending'};
  while (['pending', 'running'].includes(state.state)) {
    state = await Promise.race([cancelled, new Promise(resolve => setTimeout(resolve, 1500))
      // Unreachable for a moment: ask again
      .then(() => api('GET', `/api/confirm?id=${id}`)).catch(() => state)]);
  }
  // Denied on the other page looks the same, with this dialog still open
  if (dialog.open && dialog.dataset.id === id) dialog.close();
  if (state.state === 'done') return {confirmed: true};
  if (state.state === 'failed') throw new Error(state.error);
  toast(state.state === 'expired' ? 'Not confirmed in time. Nothing was changed.' : 'Cancelled. Nothing was changed.');
  return null;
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

function nostrPage(n) {
  const head = pageHead('Nostr', 'Clau keeps your Nostr key and signs for the Nostr apps you approve with your passkey (NIP-46, a “bunker”). The key never leaves this Umbrel.');
  if (!settings.hostname) return head + needsAddress();
  if (!n) return `${head}<section class="panel"><p class="error">Couldn’t load the signer. Reload the page.</p></section>`;
  if (!n.hasKey) {
    return `${head}<div id="nostr" class="page-body"><section class="panel">
      <h2>Add your key</h2>
      <p>Clau keeps it in its data folder, so it’s in your Umbrel’s backups. Apps never see it: they ask Clau to sign.</p>
      ${keyForms(false)}
    </section></div>`;
  }
  if (n.sealed) {
    return `${head}<div id="nostr" class="page-body"><section class="panel">
      <h2 class="row-head flush">Your key is locked ${statusPill('warn', 'Apps can’t sign')}</h2>
      <p>Clau restarted. Enter the key’s password so your Nostr apps can sign again. Login with Handshake works meanwhile.</p>
      ${n.npub ? `<div class="record"><div class="record-row"><span class="label">npub</span><code class="value">${esc(n.npub)}</code></div></div>` : ''}
      <div class="actions"><button type="button" class="primary" data-nostr="unlock">Unlock</button></div>
    </section></div>`;
  }
  const suggestions = names().filter(name => !n.names.includes(name));
  return `${head}<div id="nostr" class="page-body">
    ${n.encrypted ? '' : `<section class="panel">
      <h2 class="row-head flush">Encrypt the key with a password ${statusPill('warn', 'Not encrypted')}</h2>
      <p>The key is stored readable in Clau’s data folder: anyone who reaches your Umbrel’s files or backups can copy it.
        With a password, a copy is useless to them. Clau then asks for the password after each restart or update.</p>
      <div class="actions"><button type="button" class="primary" data-nostr="password">Set a password</button></div>
    </section>`}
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
          : statusPill('warn', 'Retrying')}${relay.error ? ` <span class="note">${esc(relay.error)}</span>` : ''}</li>`).join('')}</ul>` : ''}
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
      <h2 class="row-head flush">Back up, replace or remove the key ${n.encrypted ? statusPill('ok', 'Encrypted')
        : n.isProtected ? statusPill('ok', 'Asks for your passkey') : statusPill('warn', 'Not protected yet')}</h2>
      <p class="note">Your nsec controls your Nostr identity. Anyone who has it can post as you, forever.
        ${n.isProtected ? `These actions ask for ${n.encrypted ? `${n.names.length ? 'the passkey of one of the names above, or ' : ''}the password` : 'the passkey of one of the names above'}, and so do changes to those names, to the sign-in address and to the resolver.`
        : 'Set a password or add a name above: until then, anyone who can open this page can take the key.'}</p>
      <div class="actions"><button type="button" data-nostr="export">Show the nsec</button>
        ${n.encrypted ? '<button type="button" data-nostr="password">Change the password</button>' : ''}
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

async function nostrAction(request, message, asks = false) {
  try {
    const result = await withProof(request, asks);
    if (!result) return;
    nostrState = result.confirmed ? await api('GET', '/api/nostr') : result;
    render();
    if (message) toast(message);
  } catch (e) {
    toast(e.message, true);
  }
}

function bindNostr() {
  const panel = document.getElementById('nostr');
  if (!panel) return;
  for (const button of panel.querySelectorAll('[data-nostr="unlock"]')) {
    button.onclick = () => nostrAction(() => api('POST', '/api/nostr/unlock'), 'Unlocked. Your apps can sign again.', true);
  }
  for (const button of panel.querySelectorAll('[data-nostr="password"]')) {
    button.onclick = () => nostrAction(() => api('POST', '/api/nostr/password'), 'Password set. The key is encrypted.', true);
  }
  for (const button of panel.querySelectorAll('[data-nostr="generate"]')) {
    button.onclick = () => {
      // Protected: the passkey page explains it and asks
      if (nostrState.hasKey && !nostrState.isProtected && !confirm('Replace your Nostr key with a new one? Apps are disconnected, and the old key is gone from Clau unless you backed it up.')) return;
      nostrAction(() => api('POST', '/api/nostr/key', {generate: true}), 'New key created.', nostrState.isProtected);
    };
  }
  for (const form of panel.querySelectorAll('#nostr-import')) {
    form.onsubmit = event => {
      event.preventDefault();
      if (nostrState.hasKey && !nostrState.isProtected && !confirm('Replace your Nostr key with this one? Apps are disconnected.')) return;
      const nsec = form.querySelector('#nsec').value;
      nostrAction(() => api('POST', '/api/nostr/key', {nsec}), 'Key imported.', nostrState.isProtected);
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
  const addName = document.getElementById('nostr-add-name');
  if (addName) {
    addName.onsubmit = event => {
      event.preventDefault();
      const name = Clau.cleanName(document.getElementById('nostr-name').value);
      if (!name) return;
      // The first name shows that its passkey works; later ones take a current name's, or the password
      nostrAction(() => api('PUT', '/api/nostr', {names: [...nostrState.names, name]}), `${name} added. Publish its record.`, !nostrState.names.includes(name));
    };
  }
  for (const button of panel.querySelectorAll('[data-nostr-forget]')) {
    button.onclick = () => {
      const name = button.dataset.nostrForget;
      if (!nostrState.isProtected && !confirm(`Remove ${name} from this key? Apps stay connected, but you can no longer approve new ones with ${name}’s passkey. Its _nostr record stays in your zone until you delete it.`)) return;
      nostrAction(() => api('PUT', '/api/nostr', {names: nostrState.names.filter(x => x !== name)}), `${name} removed.`, nostrState.isProtected && nostrState.names.length > 1);
    };
  }
  const exportButton = panel.querySelector('[data-nostr="export"]');
  if (exportButton) {
    exportButton.onclick = async () => {
      let nsec;
      try {
        // Protected: the nsec appears on the HTTPS page, never here
        ({nsec} = (await withProof(() => api('POST', '/api/nostr/key/export'), nostrState.isProtected)) || {});
      } catch (e) {
        return toast(e.message, true);
      }
      if (!nsec) return;
      document.getElementById('nostr-export').innerHTML = `<div class="record"><div class="record-row"><span class="label">nsec</span>
        <code class="value">${esc(nsec)}</code><button type="button" class="copy" data-copy="${esc(nsec)}">Copy</button></div></div>`;
      bindCopy(document.getElementById('nostr-export'));
    };
  }
  const removeButton = panel.querySelector('[data-nostr="remove"]');
  if (removeButton) {
    removeButton.onclick = () => {
      if (!nostrState.isProtected && !confirm('Remove your Nostr key from Clau? Apps are disconnected, and the key is gone unless you backed it up. This can’t be undone.')) return;
      nostrAction(() => api('POST', '/api/nostr/key/remove'), 'Key removed.', nostrState.isProtected);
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
        ${s.confirmed ? `<p class="warn">Clau’s settings file was changed outside this page. Passkeys are still checked with what you confirmed:
          <code>https://${esc(s.confirmed.hostname)}</code> and <code>${esc(s.confirmed.resolver)}</code>. If you didn’t change it, someone
          reached your Umbrel’s files. Enter those values and save to put them back.</p>` : ''}
        ${s.sealed ? '<p class="note">To change these, first unlock your Nostr key on the <a href="#/nostr">Nostr page</a>.</p>'
          : s.isProtected ? '<p class="note">Changing these takes your passkey or the key’s password: they decide which passkeys Clau believes, and those protect your Nostr key.</p>' : ''}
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
    </section>` : ''}`;
}

function bindSettings() {
  const form = document.getElementById('settings');
  if (!form) return;
  form.onsubmit = async event => {
    event.preventDefault();
    const hostname = document.getElementById('hostname').value;
    const first = !settings.hostname;
    const resolver = document.getElementById('resolver').value;
    const newAddress = Clau.cleanName(hostname).replace(/^https?:\/\//, '') !== settings.hostname;
    if (settings.hostname && !settings.isProtected && newAddress &&
        !confirm('Passkeys and records made for the old address stop working. Change it anyway?')) return;
    try {
      const result = await withProof(() => api('PUT', '/api/settings', {hostname, resolver}),
        settings.isProtected && (newAddress || resolver.trim() !== settings.resolver));
      if (!result) return;
      settings = result.confirmed ? await api('GET', '/api/settings') : result;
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
          : n.sealed ? `<strong>Locked</strong>${statusPill('warn', 'Enter the password')}<span class="note">Your Nostr apps can’t sign until then.</span>`
          : `<strong class="name">${esc(shortKey(n.npub))}</strong>
            <span class="tile-pills">${n.relayStatus.length ? relaysPill(n) : ''}
              ${statusPill(n.connections.length ? 'ok' : 'todo', n.connections.length === 1 ? '1 app' : `${n.connections.length} apps`)}
              ${n.names.length ? recordsPill(n.records) : statusPill('todo', 'Add a name')}
              ${n.encrypted ? '' : statusPill('warn', 'Not encrypted')}</span>`}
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
    <span class="detail">${n && n.sealed ? 'Nostr signer locked' : n && n.hasKey ? `Nostr signer on · ${n.connections.length} ${n.connections.length === 1 ? 'app' : 'apps'}` : 'Nostr signer off'}</span></span>`;
}

function render() {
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
  // Fresh numbers for the overview and the signer, and whether the key is locked
  if (currentPage().nav === 'settings') settings = await api('GET', '/api/settings').catch(() => settings);
  if (currentPage().nav === 'nostr' || currentPage().nav === 'overview') {
    nostrState = await api('GET', '/api/nostr').catch(() => nostrState);
  }
  render();
  window.scrollTo(0, 0);
  app.focus({preventScroll: true});
});

(async () => {
  try {
    [settings, nostrState] = await Promise.all([api('GET', '/api/settings'), api('GET', '/api/nostr').catch(() => null)]);
    // New install: start with the address
    if (!settings.hostname && !location.hash) history.replaceState(null, '', '#/settings');
    // The one name an older version remembered in this browser joins the list
    const legacy = legacyName();
    if (legacy && !names().includes(legacy)) settings = await api('POST', '/api/names', {name: legacy}).catch(() => settings);
    render();
    if (settings.hostname) await checkAll();
  } catch (e) {
    app.innerHTML = `<p class="error">${esc(e.message)}</p>`;
  }
})();
