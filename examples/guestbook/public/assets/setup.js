'use strict';

// The guestbook's setup page, behind the Umbrel login: its address, the
// resolver, how to publish it, and its messages (to delete spam).
const app = document.getElementById('app');

const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const when = iso => new Date(iso).toLocaleString(undefined, {dateStyle: 'medium', timeStyle: 'short'});

async function api(method, url, body) {
  const res = await fetch(url, {
    method, headers: {'Content-Type': 'application/json', 'X-Guestbook': '1'},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function render(s, flash = '', error = '') {
  app.innerHTML = `
    ${flash ? `<p class="flash">${esc(flash)}</p>` : ''}
    <form id="settings" class="panel" novalidate>
      <h2>Address</h2>
      <p class="muted">Where people open the guestbook, at a name under one of yours. Version 1 signatures are
        tied to it, so people who are signed in are signed out when it changes.</p>
      <label for="hostname">Hostname</label>
      <div class="row"><span class="muted">https://</span><input id="hostname" value="${esc(s.hostname)}" placeholder="guestbook.galetaire" autocomplete="off" spellcheck="false"></div>
      <label for="resolver">Handshake resolver</label>
      <input id="resolver" value="${esc(s.resolver)}" autocomplete="off" spellcheck="false">
      <p class="note">Where the guestbook looks up each name’s records. It should validate DNSSEC; the default is Dit on this Umbrel.</p>
      <div class="row end"><button type="submit" class="primary">Save</button></div>
      ${error ? `<p class="error">${esc(error)}</p>` : ''}
    </form>

    ${s.hostname ? `<section class="panel">
      <h2>Publish it</h2>
      <ol class="steps">
        <li>In <strong>Castell</strong>, add the site <code>${esc(s.hostname)}</code> and point it at another app:
          <code>&lt;your Umbrel’s LAN address&gt;:${esc(s.hostPort)}</code>.</li>
        <li>Publish the A and TLSA records Castell gives you for <code>${esc(s.hostname)}</code>.</li>
        <li>On each device you sign in from, trust DANE sites: Dit’s DANE proxy, or Fingertip on a computer.</li>
        <li>Open <a href="${esc(s.origin)}/" target="_blank" rel="noopener">${esc(s.origin)}</a> and sign it.</li>
      </ol>
    </section>` : ''}

    <section class="panel">
      <h2>Messages</h2>
      ${s.messages.length ? `<ol class="messages">${s.messages.map(m => `<li>
        <p class="text">${esc(m.text)}</p>
        <div class="row between"><p class="meta"><span class="name">${esc(m.name)}/</span> <time>${esc(when(m.at))}</time></p>
          <button type="button" class="quiet" data-delete="${esc(m.id)}">Delete</button></div>
      </li>`).join('')}</ol>` : '<p class="muted">No messages yet.</p>'}
    </section>`;

  document.getElementById('settings').onsubmit = async event => {
    event.preventDefault();
    const hostname = document.getElementById('hostname').value;
    if (s.hostname && hostname.trim().toLowerCase() !== s.hostname &&
        !confirm('Everyone signed in is signed out, and you’ll need to publish the new address. Change it?')) return;
    try {
      render(await api('PUT', '/api/settings', {hostname, resolver: document.getElementById('resolver').value}), 'Saved.');
    } catch (e) {
      render(s, '', e.message);
    }
  };
  for (const button of app.querySelectorAll('[data-delete]')) {
    button.onclick = async () => {
      if (!confirm('Delete this message? It can’t be undone.')) return;
      render(await api('POST', '/api/messages/delete', {id: button.dataset.delete}), 'Deleted.');
    };
  }
}

(async () => {
  try {
    render(await api('GET', '/api/settings'));
  } catch (e) {
    app.innerHTML = `<p class="error">${esc(e.message)}</p>`;
  }
})();
