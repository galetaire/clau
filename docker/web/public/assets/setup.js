'use strict';

// Clau's setup page, behind the Umbrel login. It runs over plain HTTP, so it
// can't create passkeys itself: it links to the sign-in pages' HTTPS address.
const {esc, recordCard, bindCopy} = Clau;
const app = document.getElementById('app');
const api = (method, url, body) => Clau.api(method, url, body, {'X-Clau': '1'});
let settings = null;
let lastCheck = null;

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

// A credential ID, short enough to tell passkeys apart (the test result shows the same form)
const shortId = keyId => (keyId.length > 14 ? `${keyId.slice(0, 8)}…${keyId.slice(-4)}` : keyId);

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

function checkView(check) {
  if (!check) return '';
  const m = check.idManager;
  const pill = m.error ? statusPill('fail', 'Resolver error')
    : m.status === 'ok' ? statusPill('ok', 'Published')
    : m.status === 'other' ? statusPill('warn', 'Points elsewhere')
    : statusPill('todo', 'Not published yet');
  const devices = check.devices;
  return `<div class="check">
    <h3>Records for <span class="name">${esc(check.name)}</span></h3>
    ${check.dnssec === 'unvalidated' ? `<p class="warn"><strong>Not validated with DNSSEC.</strong> The resolver
      (<code>${esc(settings.resolver)}</code>) found these records but didn’t mark them as validated, so sites that
      check DNSSEC will refuse your sign-ins. Make sure Clau asks a validating resolver such as Dit, and that
      ${esc(check.name)}’s zone is signed: its DS record on-chain must match your DNS host’s key.</p>` : ''}
    <p class="row-head"><strong>1. Where sites send you</strong> ${pill}</p>
    ${m.error ? `<p class="error">${esc(m.error)}</p>` : ''}
    ${m.status === 'other' ? `<p class="warn">The record now says <code>${esc((m.values || []).join(' '))}</code>. Replace it with the value below.</p>` : ''}
    ${recordCard({name: m.relativeOwner, value: m.value, note: `Full name: <code>${esc(m.owner)}</code>. Publish it in ${esc(check.name)}’s zone at your DNS host.`})}
    <p class="row-head"><strong>2. Your passkey</strong> ${devices.error ? statusPill('fail', 'Resolver error')
      : devices.count && devices.passkeys.some(p => p.status !== 'ok')
        ? statusPill('warn', `${devices.passkeys.filter(p => p.status === 'ok').length} of ${devices.count} valid`)
      : devices.count ? statusPill('ok', devices.count === 1 ? '1 passkey published' : `${devices.count} passkeys published`)
      : statusPill('todo', 'None yet')}</p>
    <p>Create it on the device that will hold it (a phone, or a computer with a security key), at the sign-in address.
      The page gives you the record to publish at <code>${esc(devices.relativeOwner)}</code>.</p>
    ${passkeysView(devices)}
    ${devices.count > 1 ? '<p class="note">To tell which passkey is on which device, run a test sign-in from that device: the result shows the passkey it used.</p>' : ''}
    <div class="actions"><a class="button primary" href="https://${esc(settings.hostname)}/#/register?name=${encodeURIComponent(check.name)}" target="_blank" rel="noopener">Add a passkey</a></div>
    <p class="row-head"><strong>3. Try it</strong></p>
    <p>Signs in the way a site would, then checks the result with the records above. Version 1 ties each
      signature to the site that asked; test version 0 too if you sign in at sites built on the original
      handshake-login library.</p>
    <div class="actions"><button type="button" data-test="1">Test a sign-in</button>
      <button type="button" data-test="0">Test version 0</button></div>
  </div>`;
}

// ---------- Nostr signer ----------

let nostrState = null;
const when = iso => (iso ? new Date(iso).toLocaleString(undefined, {dateStyle: 'medium', timeStyle: 'short'}) : 'never');
const shortKey = text => (text.length > 20 ? `${text.slice(0, 12)}…${text.slice(-6)}` : text);

function keyForms(replacing) {
  return `<div class="actions"><button type="button" class="${replacing ? '' : 'primary'}" data-nostr="generate">Generate a new key</button></div>
    <form id="nostr-import" class="stack" novalidate>
      <label for="nsec">Or import your key</label>
      <span class="hint">Your nsec, from the Nostr app or signer that holds it now. Keep using the same identity and followers.</span>
      <div class="row"><input id="nsec" type="password" autocomplete="off" spellcheck="false" placeholder="nsec1…">
        <button type="submit">Import</button></div>
    </form>`;
}

function nostrPanel(n) {
  if (!n) return '';
  if (!n.hasKey) {
    return `<section class="panel" id="nostr">
      <h2>Nostr signer</h2>
      <p>Clau can keep your Nostr key and sign for your Nostr apps (NIP-46, a “bunker”). Each app is approved with your
        passkey; the key never leaves this Umbrel. Clau keeps it in its data folder, so it’s in your Umbrel’s backups.</p>
      ${keyForms(false)}
    </section>`;
  }
  const r = n.record;
  const recordPill = !r ? statusPill('todo', 'Set a name')
    : r.error ? statusPill('fail', 'Resolver error')
    : r.status === 'ok' ? statusPill('ok', 'Published')
    : r.status === 'other' ? statusPill('warn', 'Names another key')
    : statusPill('todo', 'Not published');
  return `<section class="panel" id="nostr">
    <h2>Nostr signer</h2>
    <div class="record"><div class="record-row"><span class="label">npub</span><code class="value">${esc(n.npub)}</code>
      <button type="button" class="copy" data-copy="${esc(n.npub)}">Copy</button></div></div>

    <form id="nostr-settings" class="stack" novalidate>
      <label for="nostr-name">Handshake name</label>
      <span class="hint">The name this key speaks for. You approve apps with this name’s passkey.</span>
      <input id="nostr-name" value="${esc(n.name)}" placeholder="galetaire" autocomplete="off" spellcheck="false">
      <label for="nostr-relays">Relays</label>
      <span class="hint">Where apps reach the signer. One per line.</span>
      <textarea id="nostr-relays" rows="3" spellcheck="false">${esc(n.relays.join('\n'))}</textarea>
      <div class="actions"><button type="submit" class="primary">Save</button></div>
    </form>

    ${n.relayStatus.length ? `<ul class="relays">${n.relayStatus.map(relay => `<li><code>${esc(relay.url)}</code>
      ${relay.status === 'open' ? statusPill('ok', 'Connected') : relay.status === 'connecting' ? statusPill('todo', 'Connecting')
        : statusPill('warn', 'Retrying')}${relay.error ? ` <span class="note">${esc(relay.error)}</span>` : ''}</li>`).join('')}</ul>` : ''}

    ${n.name ? `<p class="row-head"><strong>Your name’s Nostr record</strong> ${recordPill}</p>
      ${r && r.error ? `<p class="error">${esc(r.error)}</p>` : ''}
      ${r && r.status === 'other' ? `<p class="warn">The record now names another key (<code>${esc(r.found.map(shortKey).join(', '))}</code>).
        Replace it with this one, or import that key instead.</p>` : ''}
      ${r && r.status !== 'ok' ? `<p>Publish it so Handshake-aware apps can check that <strong>${esc(n.name)}</strong> is this key
        (and set your profile’s NIP-05 to <code>${esc(n.name)}</code>). If you use Castell, add this npub in the site’s
        <em>Nostr identities</em> card instead: it publishes the same record and NIP-05’s nostr.json.</p>
        ${recordCard({name: r.relativeOwner, value: r.value, note: `Full name: <code>${esc(r.owner)}</code>`})}` : ''}` : ''}

    <p class="row-head"><strong>Connect an app</strong></p>
    ${n.name && n.origin ? `<p>Open <a href="${esc(n.origin)}/#/nostr" target="_blank" rel="noopener">${esc(n.origin.replace(/^https?:\/\//, ''))}/#/nostr</a>
      on a device with your passkey, then create a <code>bunker://</code> link or paste the app’s <code>nostrconnect://</code> link.
      Approving needs your passkey, so it happens there rather than here.</p>`
      : '<p class="muted">Set the Handshake name above first.</p>'}

    <p class="row-head"><strong>Connected apps</strong> ${statusPill(n.connections.length ? 'ok' : 'todo', String(n.connections.length))}</p>
    ${n.connections.length ? n.connections.map(c => `<div class="record">
      <div class="record-row"><span class="label">App</span><span>${esc(c.name || 'Unnamed app')}${c.url ? ` · <a href="${esc(c.url)}" target="_blank" rel="noopener noreferrer">${esc(c.url.replace(/^https?:\/\//, ''))}</a>` : ''}</span>
        <button type="button" data-remove-app="${esc(c.pubkey)}">Remove</button></div>
      <p class="note">Connected ${esc(when(c.createdAt))} through ${esc(c.how || 'a link')}${c.approvedWith ? `, approved with passkey <code>${esc(shortId(c.approvedWith))}</code>` : ''}.
        Last used ${esc(when(c.lastUsed))}, ${esc(String(c.requests || 0))} ${c.requests === 1 ? 'request' : 'requests'}. App key <code>${esc(shortKey(c.pubkey))}</code>.</p>
    </div>`).join('') : '<p class="muted">No apps yet.</p>'}

    ${n.activity.length ? `<details class="remove"><summary>Recent activity</summary><ul class="activity">${n.activity.map(a => `<li>
      <span class="note">${esc(when(a.at))}</span> ${esc(a.app)}: <code>${esc(a.method)}</code>${a.detail ? ` ${esc(a.detail)}` : ''}</li>`).join('')}</ul></details>` : ''}

    <details class="remove">
      <summary>Back up, replace or remove the key</summary>
      <p class="note">Your nsec controls your Nostr identity. Anyone who has it can post as you, forever.</p>
      <div class="actions"><button type="button" data-nostr="export">Show the nsec</button>
        <button type="button" data-nostr="remove">Remove the key from Clau</button></div>
      <div id="nostr-export"></div>
      <p class="note">Replacing the key disconnects every app.</p>
      ${keyForms(true)}
    </details>
  </section>`;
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
      nostrAction(() => api('POST', '/api/nostr/key', {generate: true}), 'New key created.');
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
        name: document.getElementById('nostr-name').value,
        relays: document.getElementById('nostr-relays').value.split(/\s+/).filter(Boolean),
      }), 'Saved.');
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
  for (const button of panel.querySelectorAll('[data-remove-app]')) {
    button.onclick = () => nostrAction(() => api('POST', '/api/nostr/connections/remove', {pubkey: button.dataset.removeApp}), 'App removed.');
  }
}

function render() {
  const s = settings;
  app.innerHTML = `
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
    </section>

    <section class="panel">
      <h2>Your names</h2>
      <form id="check" class="stack" novalidate>
        <label for="name">Handshake name</label>
        <div class="row"><input id="name" placeholder="galetaire" autocomplete="off" spellcheck="false" value="${esc(lastCheck ? lastCheck.name : '')}">
          <button type="submit" class="primary">Check</button></div>
      </form>
      <div id="result">${checkView(lastCheck)}</div>
    </section>

    ${nostrPanel(nostrState)}` : ''}`;
  bindCopy(app);
  bindNostr();

  document.getElementById('settings').onsubmit = async event => {
    event.preventDefault();
    const hostname = document.getElementById('hostname').value;
    if (s.hostname && Clau.cleanName(hostname).replace(/^https?:\/\//, '') !== s.hostname &&
        !confirm('Passkeys and records made for the old address stop working. Change it anyway?')) return;
    try {
      settings = await api('PUT', '/api/settings', {hostname, resolver: document.getElementById('resolver').value});
      lastCheck = null;
      render();
      toast('Saved.');
    } catch (e) {
      toast(e.message, true);
    }
  };
  const check = document.getElementById('check');
  if (check) {
    check.onsubmit = async event => {
      event.preventDefault();
      const button = check.querySelector('button');
      button.disabled = true;
      try {
        lastCheck = await api('POST', '/api/check', {name: document.getElementById('name').value});
        render();
      } catch (e) {
        toast(e.message, true);
      }
      button.disabled = false;
    };
  }
  for (const test of app.querySelectorAll('[data-test]')) {
    test.onclick = async () => {
      // Open the window first, in the click, so popup blockers allow it
      const win = window.open('about:blank', '_blank');
      try {
        const {url} = await api('POST', '/api/test', {name: lastCheck.name, version: Number(test.dataset.test)});
        if (win) win.location = url;
        else location.href = url;
      } catch (e) {
        if (win) win.close();
        toast(e.message, true);
      }
    };
  }
}

(async () => {
  try {
    [settings, nostrState] = await Promise.all([api('GET', '/api/settings'), api('GET', '/api/nostr').catch(() => null)]);
    render();
  } catch (e) {
    app.innerHTML = `<p class="error">${esc(e.message)}</p>`;
  }
})();
