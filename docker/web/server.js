'use strict';

// Clau: a self-hosted Handshake ID manager. Two listeners:
// - ADMIN_PORT, behind the Umbrel login (app_proxy): the setup page.
// - PUBLIC_PORT, published on the Umbrel for Castell to serve over HTTPS at
//   your ID manager's name: the sign-in pages, a read-only lookup of the
//   records they need, and the result page of a test sign-in.
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');
const auth = require('./lib/auth');
const dns = require('./lib/dns');
const {createConfirmations} = require('./lib/confirm');
const settings = require('./lib/settings');
const {createSigner} = require('./lib/signer');
const {isTrustedSource} = require('./lib/source');

const ADMIN_PORT = Number(process.env.PORT || 3000);
const PUBLIC_PORT = Number(process.env.CLAU_PUBLIC_PORT || 3001);
const HOST_PORT = Number(process.env.CLAU_HOST_PORT || 4750);
const PUBLIC_DIR = path.join(__dirname, 'public');
const MAX_BODY = 64 * 1024;
const TEST_TTL = 10 * 60 * 1000;

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
};

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// ---------- DNS ----------

// TXT values at a name, through the configured Handshake resolver, and whether
// the resolver validated them (DNSSEC)
async function lookupTxt(name) {
  const response = await dns.query(settings.load().resolver, name, 'TXT');
  return {values: response.answers.map(answer => answer.value), authenticated: response.authenticated};
}

// Where the sign-in pages are reached: https://<hostname>, or for local testing
// at a *.localhost name (which browsers treat as secure), plain HTTP on the host port
function publicOrigin(hostname) {
  return /(^|\.)localhost$/.test(hostname) ? `http://${hostname}:${HOST_PORT}` : `https://${hostname}`;
}

// What the sign-in pages may look up: _idmanager and _auth records only, so the
// public port isn't a general DNS service.
const PUBLIC_NAME_RE = /^(_idmanager|[0-9a-f]{16}\._auth)\.[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;

async function publicLookup(name) {
  name = String(name || '').toLowerCase().replace(/\.$/, '');
  if (!PUBLIC_NAME_RE.test(name)) throw new HttpError(400, 'Only _idmanager and _auth records can be looked up here.');
  try {
    const response = await dns.query(settings.load().resolver, name, 'TXT');
    return {name, rcode: response.rcode, authenticated: response.authenticated, values: response.answers.map(a => a.value)};
  } catch (e) {
    throw new HttpError(502, `The Handshake resolver didn't answer (${e.message}).`);
  }
}

// ---------- test sign-ins ----------

// id -> {challenge, name, version, origin, expires}; single use
const tests = new Map();

// A sign-in as a site would start it. The site is Clau itself (its /check page),
// in version 1 (PROTOCOL-V1.md) or, to test sites on the original library, version 0.
function startTest(body) {
  const {hostname} = settings.load();
  if (!hostname) throw new HttpError(400, 'Set the hostname of your ID manager first.');
  const name = String(body.name || '').trim().toLowerCase().replace(/\/$/, '');
  if (!settings.HOST_RE.test(name)) throw new HttpError(400, 'Enter a Handshake name, like galetaire.');
  const version = Number(body.version ?? 1) === 0 ? 0 : 1;
  for (const [id, test] of tests) if (test.expires < Date.now()) tests.delete(id);
  const id = crypto.randomBytes(12).toString('hex');
  // Hex: version 0 sites using the original library fail on some base64 challenges (README)
  const challenge = crypto.randomBytes(24).toString('hex');
  const origin = publicOrigin(hostname);
  tests.set(id, {challenge, name, version, origin, expires: Date.now() + TEST_TTL});
  const url = auth.requestUrl({idManagerUrl: origin, name, challenge, callbackUrl: `${origin}/check?t=${id}`, version});
  return {url, version};
}

async function finishTest(body) {
  const test = tests.get(String(body.t || ''));
  if (!test || test.expires < Date.now()) throw new HttpError(404, 'This test has expired. Start a new one from Clau\'s setup page.');
  tests.delete(String(body.t));
  const result = await auth.verifyResponse(String(body.response || ''), {
    challenge: test.challenge, origin: test.origin, name: test.name, lookupTxt, allowV0: test.version === 0,
  });
  if (result.ok && result.version !== test.version) return {ok: false, reason: `asked for version ${test.version}, got version ${result.version}`};
  return result;
}

// ---------- Nostr signer (NIP-46) ----------

// The address and resolver passkeys are checked against. With the key encrypted,
// the ones confirmed and kept with it: settings.json could be edited by anyone
// who reaches Clau's files.
const trusted = () => {
  const {hostname, resolver} = signer.identity().trust || settings.load();
  return {hostname, resolver};
};
const signerOrigin = () => {
  const {hostname} = trusted();
  return hostname ? publicOrigin(hostname) : '';
};

// Approvals are version 1 sign-ins at Clau's own origin, as any of the key's
// names: the page signs as the one whose passkey is at hand
async function verifyPasskey(fragment, {challenge, names}) {
  const {resolver} = trusted();
  const lookup = async name => {
    const response = await dns.query(resolver, name, 'TXT');
    return {values: response.answers.map(answer => answer.value), authenticated: response.authenticated};
  };
  const result = await auth.verifyResponse(fragment, {challenge, origin: signerOrigin(), lookupTxt: lookup});
  if (result.ok && !names.includes(result.name)) return {ok: false, reason: `${result.name} isn't one of this Nostr key's names.`};
  return result;
}

const signer = createSigner({dataDir: settings.DATA, origin: signerOrigin, verifyPasskey});

// The signer's errors are meant for people: show them as such
const plain = fn => async body => {
  try {
    return await fn(body);
  } catch (e) {
    throw e instanceof HttpError ? e : new HttpError(400, e.message);
  }
};

// The signer's state, and whether the name's _nostr record (NOSTR-RECORD.md
// in Castell) names this key
async function nostrView() {
  const status = signer.status();
  // Each name's _nostr record, looked up in parallel
  const records = status.pubkey ? await Promise.all(status.names.map(async name => {
    const owner = `_nostr.${name}`;
    const record = {name, owner, relativeOwner: '_nostr', value: `v=nostr1;pk=${status.pubkey}`};
    try {
      const response = await dns.query(settings.load().resolver, owner, 'TXT');
      const keys = response.answers.map(a => a.value).filter(v => /^\s*v=nostr1\s*;/.test(v))
        .map(v => (/(?:^|;)\s*pk=([0-9a-f]{64})/i.exec(v) || [])[1]).filter(Boolean).map(k => k.toLowerCase());
      Object.assign(record, {found: keys, status: !keys.length ? 'missing' : keys.length === 1 && keys[0] === status.pubkey ? 'ok' : 'other'});
    } catch (e) {
      record.error = e.message;
    }
    return record;
  })) : [];
  const {activity, ...rest} = status;
  return {...rest, records, isProtected: isProtected(), activity: activity.slice(0, 20), origin: signerOrigin()};
}

// ---------- the key's lock ----------
//
// The Umbrel login alone can't show, replace or remove a protected Nostr key,
// nor change what a passkey is checked against: the key's names, the sign-in
// address, the resolver. Those take one of:
// - a passkey of one of the key's names, once it has one;
// - the key's password, once it's encrypted with one.
// Both are given on the HTTPS pages (lib/confirm.js). After a restart an
// encrypted key is locked: only the password opens it.

const confirmations = createConfirmations({verifyPasskey});

// The names whose passkey counts
const keyNames = () => signer.identity().names;

// What proves it's you, for the key as it is now
function proofs() {
  const {hasKey, sealed, encrypted, names} = signer.identity();
  if (!hasKey || sealed) return [];
  return [...(names.length && trusted().hostname ? ['passkey'] : []), ...(encrypted ? ['password'] : [])];
}
const isProtected = () => signer.identity().sealed || proofs().length > 0;

// settings.json no longer says what was confirmed with the encrypted key
function untrustedSettings() {
  const {trust} = signer.identity();
  const {hostname, resolver} = settings.load();
  return !!trust && (trust.hostname !== hostname || trust.resolver !== resolver);
}

function requireUnlocked() {
  if (signer.identity().sealed) throw new HttpError(400, 'Your Nostr key is locked. Unlock it with its password first, on the Nostr page.');
}

// What the setup page gets instead of the result: where to confirm, and
// whether the password can also be typed on the setup page
function askProof(request) {
  const item = {proofs, signers: keyNames, checkPassword: signer.checkPassword, ...request};
  const id = confirmations.create(item);
  return {confirm: {id, url: `${signerOrigin()}/#/confirm?id=${id}`, title: request.title, here: !request.onlyThere && item.proofs().includes('password')}};
}

const keyRoutes = {
  async names(body) {
    requireUnlocked();
    const wanted = signer.cleanNames(body.names !== undefined ? body.names : body.name ? [body.name] : []);
    const {hasKey, encrypted, names} = signer.identity();
    const added = wanted.filter(n => !names.includes(n));
    const removed = names.filter(n => !wanted.includes(n));
    // Applied to the list as it is by then: only these names change
    const apply = () => {
      const next = [...keyNames().filter(n => !removed.includes(n)), ...added];
      if (hasKey && !next.length && names.length) throw new Error('Keep at least one name: its passkey protects the key. Add another first, or remove the key.');
      signer.configure({names: next});
    };
    if (!added.length && !removed.length) return;
    if (hasKey && names.length && !wanted.length) return apply(); // the error above
    if (hasKey && !names.length && !encrypted) {
      // Nothing protects the key yet: the first name does from now on, so it
      // has to show that its passkey works. If the key got a name or a password
      // meanwhile, those decide instead
      if (!trusted().hostname) throw new Error('Set Clau’s sign-in address first.');
      if (added.length > 1) throw new Error('Add the first name on its own.');
      return askProof({
        title: `Protect your Nostr key with ${added[0]}`,
        text: [`From now on, showing, replacing or removing the key takes the passkey of ${added[0]}, and so does changing Clau’s sign-in address or resolver.`],
        button: 'Protect',
        proofs: () => (isProtected() ? proofs() : ['passkey']),
        signers: () => (keyNames().length ? keyNames() : added),
        run: apply,
      });
    }
    if (!isProtected()) return apply();
    return askProof({
      title: added.length ? `Add ${added.join(', ')} to your Nostr key` : `Remove ${removed.join(', ')} from your Nostr key`,
      text: [
        ...(added.length ? [`The passkeys of ${added.join(', ')} will be able to approve apps, show the key and change it.`] : []),
        ...(removed.length ? [`The passkeys of ${removed.join(', ')} will no longer approve apps or change the key.`] : []),
      ],
      button: added.length ? 'Add' : 'Remove',
      run: apply,
    });
  },

  async setKey(body) {
    requireUnlocked();
    const generate = body.generate === true;
    const npub = generate ? '' : signer.npubOf(body.nsec); // an invalid nsec fails here
    const run = () => signer.setKey({generate, nsec: body.nsec});
    if (!isProtected()) return run();
    return askProof({
      title: 'Replace your Nostr key',
      text: [
        generate ? 'Clau makes a new key, which starts a new Nostr identity.' : `The new key is ${npub}.`,
        'Every app is disconnected, and the current key is gone from Clau unless you backed it up.',
      ],
      button: 'Replace',
      run,
    });
  },

  async removeKey() {
    requireUnlocked();
    if (!isProtected()) return signer.removeKey();
    return askProof({
      title: 'Remove your Nostr key from Clau',
      text: ['Every app is disconnected, and the key is gone unless you backed it up. This can’t be undone.'],
      button: 'Remove',
      run: () => signer.removeKey(),
    });
  },

  async exportKey() {
    requireUnlocked();
    const run = () => ({nsec: signer.exportKey()});
    if (!isProtected()) return run();
    return askProof({
      title: 'Show your Nostr secret key',
      text: ['The nsec appears on this page. Anyone who has it can post as you, forever: check that nobody can see your screen.'],
      button: 'Show it',
      onlyThere: true,
      run,
    });
  },

  // Encrypt the key with a password, or change it
  async password() {
    requireUnlocked();
    const {hasKey, encrypted} = signer.identity();
    if (!hasKey) throw new Error('Add a Nostr key first.');
    if (!trusted().hostname) throw new Error('Set Clau’s sign-in address first.');
    return askProof({
      title: encrypted ? 'Change your Nostr key’s password' : 'Encrypt your Nostr key with a password',
      text: [
        'Clau asks for this password after every restart or update. Until you enter it, your Nostr apps can’t sign.',
        'If you forget it, nobody can recover the key from Clau: keep your own copy of the nsec.',
      ],
      button: encrypted ? 'Change it' : 'Encrypt',
      // Without a name or a password there is nothing to prove yet
      proofs: () => (isProtected() ? proofs() : ['none']),
      newPassword: true,
      onlyThere: true,
      run: password => signer.setPassword(password, trusted()),
    });
  },

  async unlock() {
    if (!signer.identity().sealed) return null;
    return askProof({
      title: 'Unlock your Nostr key',
      text: ['Clau restarted, so your Nostr apps can’t sign until you enter the key’s password.'],
      button: 'Unlock',
      proofs: () => ['password'],
      checkPassword: password => (signer.identity().sealed ? signer.unlock(password) : signer.checkPassword(password)),
      run: () => {},
    });
  },
};

// A changed key or name list answers with the signer's state; one that waits
// for proof, with where to confirm it
const keyChange = fn => plain(async body => (await fn(body)) || nostrView());

// ---------- admin ----------

function settingsView() {
  const current = settings.load();
  return {
    ...current,
    isProtected: isProtected(),
    sealed: signer.identity().sealed,
    // What is confirmed, if the file says something else (see trusted)
    confirmed: untrustedSettings() ? trusted() : null,
    hostPort: HOST_PORT,
    idManagerRecord: current.hostname ? auth.idManagerRecord(publicOrigin(current.hostname)) : '',
  };
}

async function saveSettings(body) {
  const current = settings.load();
  const hostname = String(body.hostname ?? current.hostname).trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/.]+$/, '');
  if (hostname && !settings.HOST_RE.test(hostname)) throw new HttpError(400, 'Enter a hostname such as id.galetaire, without https://.');
  if (hostname && !hostname.includes('.')) {
    throw new HttpError(400, 'Use a name under your name, such as id.galetaire: browsers may refuse passkeys for a bare top-level name.');
  }
  const resolver = String(body.resolver ?? current.resolver).trim();
  try {
    if (!/^https:\/\//i.test(resolver)) dns.parseServer(resolver);
  } catch (e) {
    throw new HttpError(400, 'Enter the resolver as host:port (e.g. host.docker.internal:5300) or an https:// DNS-over-HTTPS URL.');
  }
  // Compared with what was confirmed, so an edited settings.json shows as a change
  const before = trusted();
  const changed = [
    ...(hostname !== before.hostname ? [`Sign-in address: ${before.hostname || 'none'} → ${hostname || 'none'}`] : []),
    ...(resolver !== before.resolver ? [`Resolver: ${before.resolver} → ${resolver}`] : []),
  ];
  const run = () => {
    if (signer.identity().encrypted) signer.setTrust({hostname, resolver});
    settings.save({...settings.load(), hostname, resolver});
  };
  if (signer.identity().sealed) {
    if (hostname !== current.hostname || resolver !== current.resolver) requireUnlocked();
    return settingsView();
  }
  if (changed.length && isProtected()) {
    if (resolver !== before.resolver) {
      // Passkeys are checked through it: a wrong address would lock you out
      try {
        await dns.query(resolver, `_idmanager.${keyNames()[0] || hostname}`, 'TXT');
      } catch (e) {
        throw new HttpError(400, `That resolver doesn't answer (${e.message}), so Clau couldn't check your passkeys any more. Nothing was changed.`);
      }
    }
    return askProof({
      title: `Change Clau’s ${hostname === before.hostname ? 'resolver' : resolver === before.resolver ? 'sign-in address' : 'sign-in address and resolver'}`,
      text: [
        ...changed,
        ...(hostname !== before.hostname ? ['Passkeys and records made for the current address stop working: you’ll need new ones for the new address.'] : []),
        ...(resolver !== before.resolver ? ['Clau believes what this resolver says about your passkeys. Only use one you trust.'] : []),
      ],
      button: 'Change',
      run,
    });
  }
  run();
  return settingsView();
}

// The names listed on the setup page: add or remove one, returns the settings
const MAX_NAMES = 50;
function cleanName(body) {
  const name = String(body.name || '').trim().toLowerCase().replace(/[/.]+$/, '');
  if (!settings.HOST_RE.test(name)) throw new HttpError(400, 'Enter a Handshake name, like galetaire.');
  return name;
}
function addName(body) {
  const current = settings.load();
  const name = cleanName(body);
  const names = Array.isArray(current.names) ? current.names : [];
  if (!names.includes(name)) {
    if (names.length >= MAX_NAMES) throw new HttpError(400, `Up to ${MAX_NAMES} names.`);
    settings.save({...current, names: [...names, name]});
  }
  return settingsView();
}
function removeName(body) {
  const current = settings.load();
  const name = cleanName(body);
  settings.save({...current, names: (current.names || []).filter(n => n !== name)});
  return settingsView();
}

// The records a name needs for this ID manager, and what the resolver sees
async function checkName(body) {
  const {hostname} = settings.load();
  if (!hostname) throw new HttpError(400, 'Set the hostname of your ID manager first.');
  const name = String(body.name || '').trim().toLowerCase().replace(/\/$/, '');
  if (!settings.HOST_RE.test(name)) throw new HttpError(400, 'Enter a Handshake name, like galetaire.');
  const wanted = auth.idManagerRecord(publicOrigin(hostname));
  const owner = auth.authOwner(name, hostname);
  const look = async query => {
    try {
      const response = await dns.query(settings.load().resolver, query, 'TXT');
      return {values: response.answers.map(a => a.value), authenticated: response.authenticated, rcode: response.rcode};
    } catch (e) {
      return {error: e.message};
    }
  };
  const [manager, device] = await Promise.all([look(`_idmanager.${name}`), look(owner)]);
  const managerRecords = (manager.values || []).map(auth.parseRecord).filter(r => r.v === '0');
  const passkeys = (device.values || []).filter(v => auth.parseRecord(v).v === '0').map(auth.inspectAuthRecord);
  // Answers with records the resolver didn't validate: sites that check DNSSEC refuse them
  const unvalidated = [manager, device].some(answer => answer.values && answer.values.length && answer.authenticated !== true);
  return {
    name,
    dnssec: unvalidated ? 'unvalidated' : 'ok',
    idManager: {
      owner: `_idmanager.${name}`, relativeOwner: '_idmanager', value: wanted, ...manager,
      status: manager.error ? 'error'
        : managerRecords.some(r => r.url && r.url.replace(/\/+$/, '') === publicOrigin(hostname)) ? 'ok'
        : managerRecords.length ? 'other' : 'missing',
    },
    devices: {
      owner, relativeOwner: owner.slice(0, -(name.length + 1)), ...device,
      count: passkeys.length,
      passkeys,
    },
  };
}

// ---------- HTTP plumbing ----------

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new HttpError(413, 'Request too large.'));
        req.destroy();
      } else chunks.push(chunk);
    });
    req.on('end', () => {
      if (!size) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch (e) {
        reject(new HttpError(400, 'Invalid JSON.'));
      }
    });
    req.on('error', reject);
  });
}

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

function send(res, status, body, type = 'application/json; charset=utf-8') {
  res.writeHead(status, {...SECURITY_HEADERS, 'Content-Type': type, 'Cache-Control': 'no-store'});
  res.end(type.startsWith('application/json') ? JSON.stringify(body) : body);
}

function sendFile(res, file) {
  const full = path.join(PUBLIC_DIR, file);
  if (!full.startsWith(PUBLIC_DIR + path.sep) || !fs.existsSync(full) || !fs.statSync(full).isFile()) {
    return send(res, 404, 'Not found', 'text/plain; charset=utf-8');
  }
  res.writeHead(200, {...SECURITY_HEADERS, 'Content-Type': TYPES[path.extname(full)] || 'application/octet-stream', 'Cache-Control': 'no-cache'});
  fs.createReadStream(full).pipe(res);
}

function handler(routes, pages, {trusted}) {
  return async (req, res) => {
    try {
      if (trusted && !(await isTrustedSource(req.socket.remoteAddress))) {
        return send(res, 403, 'Open Clau from your Umbrel.', 'text/plain; charset=utf-8');
      }
      const url = new URL(req.url, 'http://localhost');
      const route = routes[`${req.method} ${url.pathname}`];
      if (route) {
        // Changes need a custom header, so other sites open in the browser can't make them
        if (req.method !== 'GET' && trusted && req.headers['x-clau'] !== '1') throw new HttpError(403, 'Missing X-Clau header.');
        const body = req.method === 'GET' ? Object.fromEntries(url.searchParams) : await readJson(req);
        return send(res, 200, await route(body));
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, {error: 'Method not allowed.'});
      if (pages[url.pathname]) return sendFile(res, pages[url.pathname]);
      if (/^\/(assets\/[\w.-]+)$/.test(url.pathname)) return sendFile(res, url.pathname.slice(1));
      return send(res, 404, 'Not found', 'text/plain; charset=utf-8');
    } catch (e) {
      const status = e.status || 500;
      if (status === 500) console.error(e);
      return send(res, status, {error: status === 500 ? 'Something went wrong in Clau; see its log.' : e.message});
    }
  };
}

const adminRoutes = {
  'GET /api/settings': () => settingsView(),
  'PUT /api/settings': body => saveSettings(body),
  'POST /api/check': body => checkName(body),
  'POST /api/names': body => addName(body),
  'POST /api/names/remove': body => removeName(body),
  'POST /api/test': body => startTest(body),
  'GET /api/nostr': () => nostrView(),
  'PUT /api/nostr': plain(async body => {
    if (body.relays !== undefined) signer.configure({relays: body.relays});
    const waiting = body.names !== undefined || body.name !== undefined ? await keyRoutes.names(body) : null;
    return waiting || nostrView();
  }),
  'POST /api/nostr/key': keyChange(keyRoutes.setKey),
  'POST /api/nostr/key/remove': keyChange(keyRoutes.removeKey),
  'POST /api/nostr/key/export': plain(keyRoutes.exportKey),
  'POST /api/nostr/password': plain(keyRoutes.password),
  'POST /api/nostr/unlock': keyChange(keyRoutes.unlock),
  // The password typed on the setup page, for when the sign-in page is broken
  'POST /api/confirm': plain(async body => {
    const {ok, reason} = await confirmations.confirm(body.id, {password: body.password}, {here: true});
    return ok ? {ok} : {ok, reason};
  }),
  'GET /api/confirm': body => confirmations.status(body.id),
  'POST /api/confirm/cancel': body => {
    confirmations.deny(body.id);
    return {ok: true};
  },
  'POST /api/nostr/connections/rename': plain(async body => {
    signer.renameConnection(String(body.pubkey || ''), body.label);
    return nostrView();
  }),
  'POST /api/nostr/connections/remove': plain(async body => {
    signer.removeConnection(String(body.pubkey || ''));
    return nostrView();
  }),
};
const publicRoutes = {
  'GET /api/info': () => ({hostname: settings.load().hostname}),
  'GET /api/txt': body => publicLookup(body.name),
  'POST /api/test/verify': body => finishTest(body),
  'GET /api/nostr/info': () => signer.publicInfo(),
  'POST /api/nostr/approvals': plain(body => signer.newApproval({type: body.type, uri: body.uri})),
  'GET /api/nostr/approval': plain(body => signer.approvalView(body.id)),
  'POST /api/nostr/approve': plain(body => signer.approve(body.id, body.response)),
  'POST /api/nostr/deny': plain(body => {
    signer.deny(body.id);
    return {ok: true};
  }),
  'GET /api/confirm': plain(body => confirmations.view(body.id)),
  'POST /api/confirm': plain(body => confirmations.confirm(body.id, {response: body.response, password: body.password, newPassword: body.newPassword})),
  'POST /api/confirm/deny': body => {
    confirmations.deny(body.id);
    return {ok: true};
  },
};

const admin = http.createServer(handler(adminRoutes, {'/': 'setup.html'}, {trusted: true}));
const pub = http.createServer(handler(publicRoutes, {'/': 'login.html', '/check': 'login.html'}, {trusted: false}));

admin.listen(ADMIN_PORT, () => console.log(`Clau setup on port ${ADMIN_PORT}`));
pub.listen(PUBLIC_PORT, () => console.log(`Clau sign-in pages on port ${PUBLIC_PORT} (host port ${HOST_PORT})`));
signer.start();

module.exports = {admin, pub, signer};
