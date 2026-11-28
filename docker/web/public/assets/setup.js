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
    </section>` : ''}`;
  bindCopy(app);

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
    settings = await api('GET', '/api/settings');
    render();
  } catch (e) {
    app.innerHTML = `<p class="error">${esc(e.message)}</p>`;
  }
})();
