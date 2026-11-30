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
const arrel = require('./lib/arrel');
const auth = require('./lib/auth');
const dns = require('./lib/dns');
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

const signerOrigin = () => {
  const {hostname} = settings.load();
  return hostname ? publicOrigin(hostname) : '';
};

// Approvals are version 1 sign-ins at Clau's own origin, as the key's name
const signer = createSigner({
  dataDir: settings.DATA,
  origin: signerOrigin,
  // Any of the key's names: the page signs as the one whose passkey is at hand
  verifyPasskey: async (fragment, {challenge, names}) => {
    const result = await auth.verifyResponse(fragment, {challenge, origin: signerOrigin(), lookupTxt});
    if (result.ok && !names.includes(result.name)) return {ok: false, reason: `${result.name} isn't one of this Nostr key's names.`};
    return result;
  },
});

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
    record.arrel = await arrelFor(name);
    return record;
  })) : [];
  const {activity, ...rest} = status;
  return {...rest, records, activity: activity.slice(0, 20), origin: signerOrigin()};
}

// ---------- Arrel ----------
//
// With Clau paired to Arrel (lib/arrel.js), the records go into the owner's
// zone from here instead of being copied by hand. A name is published only if
// Arrel serves it as a zone of its own (a top-level Handshake name).

// What Arrel holds for a name: {paired, inArrel, records} or {paired, error}
async function arrelFor(name) {
  const current = settings.load();
  if (!arrel.configured(current)) return {paired: false};
  try {
    const zone = (await arrel.zones(current)).zones.find(z => z.name === name);
    return {paired: true, inArrel: !!zone, records: zone ? zone.records : []};
  } catch (e) {
    return {paired: true, error: e.message};
  }
}

const arrelCall = async fn => {
  try {
    return await fn(settings.load());
  } catch (e) {
    throw e instanceof arrel.ArrelError ? new HttpError(502, e.message) : e;
  }
};

// The setup page publishes _idmanager or _nostr: Arrel makes them live at once
async function publishToArrel(body) {
  const name = String(body.name || '').trim().toLowerCase();
  const {hostname} = settings.load();
  let owner;
  let value;
  if (body.record === 'idmanager') {
    if (!hostname) throw new HttpError(400, 'Set the hostname of your ID manager first.');
    owner = '_idmanager';
    value = auth.idManagerRecord(publicOrigin(hostname));
  } else if (body.record === 'nostr') {
    const status = signer.status();
    if (!status.pubkey || !status.names.includes(name)) throw new HttpError(400, `The Nostr signer has no key for ${name}.`);
    owner = '_nostr';
    value = `v=nostr1;pk=${status.pubkey}`;
  } else {
    throw new HttpError(400, 'Publish which record?');
  }
  if (!settings.HOST_RE.test(name)) throw new HttpError(400, 'Enter a Handshake name, like galetaire.');
  return arrelCall(current => arrel.put(current, name, owner, value));
}

// Removing a passkey from the setup page: Arrel takes it away at once
async function removeFromArrel(body) {
  const name = String(body.name || '').trim().toLowerCase();
  const {hostname} = settings.load();
  if (!hostname || !settings.HOST_RE.test(name)) throw new HttpError(400, 'Which name?');
  const owner = auth.authOwner(name, hostname).slice(0, -(name.length + 1));
  return arrelCall(current => arrel.remove(current, name, owner, String(body.value || '')));
}

// The public page sends a new passkey's record: Arrel keeps it pending until
// the owner approves it there. Anyone can open that page, so this only ever
// suggests; a few per hour at most, so it can't flood Arrel's list.
const sentPasskeys = [];
const PASSKEYS_PER_HOUR = 20;

async function sendPasskey(body) {
  const current = settings.load();
  if (!arrel.configured(current) || !current.hostname) return {sent: false};
  const name = String(body.name || '').trim().toLowerCase();
  if (!settings.HOST_RE.test(name)) throw new HttpError(400, 'Enter a Handshake name, like galetaire.');
  const value = String(body.value || '');
  const passkey = auth.inspectAuthRecord(value);
  if (passkey.status !== 'ok' || value.length > 1000) throw new HttpError(400, 'That is not a passkey record.');
  const now = Date.now();
  while (sentPasskeys.length && sentPasskeys[0] < now - 3600 * 1000) sentPasskeys.shift();
  if (sentPasskeys.length >= PASSKEYS_PER_HOUR) throw new HttpError(429, 'Too many new passkeys this hour. Publish the record by hand, or try later.');
  const owner = auth.authOwner(name, current.hostname).slice(0, -(name.length + 1));
  try {
    const zone = (await arrel.zones(current)).zones.find(z => z.name === name);
    if (!zone) return {sent: false};
    sentPasskeys.push(now);
    const result = await arrel.put(current, name, owner, value);
    return {sent: true, status: result.status, code: passkey.keyId.slice(0, 8)};
  } catch (e) {
    // Arrel unreachable or the code refused: the page shows the record to copy instead
    console.error(`[Clau] Arrel: ${e.message}`);
    return {sent: false};
  }
}

// ---------- admin ----------

function settingsView() {
  const {arrel: paired, ...current} = settings.load();
  return {
    ...current,
    // The pairing code itself stays on the server
    arrel: {paired: !!(paired && paired.code), address: arrel.address({arrel: paired}), defaultAddress: arrel.DEFAULT_ADDRESS},
    hostPort: HOST_PORT,
    idManagerRecord: current.hostname ? auth.idManagerRecord(publicOrigin(current.hostname)) : '',
  };
}

function saveSettings(body) {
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
  let paired = current.arrel || null;
  if (body.arrelUnpair === true) {
    paired = null;
  } else if (body.arrelCode !== undefined || body.arrelAddress !== undefined) {
    const code = String(body.arrelCode ?? '').trim() || (paired && paired.code) || '';
    if (code && !arrel.CODE_RE.test(code)) throw new HttpError(400, 'Paste the whole code from Arrel\'s Connection page (it starts with arrel1_).');
    const address = String(body.arrelAddress ?? '').trim().replace(/^https?:\/\//, '').replace(/\/+$/, '');
    if (address && !arrel.ADDRESS_RE.test(address)) throw new HttpError(400, `Enter Arrel's address as host:port, like ${arrel.DEFAULT_ADDRESS}.`);
    paired = code ? {code, ...(address && address !== arrel.DEFAULT_ADDRESS ? {address} : {})} : null;
  }
  settings.save({...current, hostname, resolver, arrel: paired});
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
  const [manager, device, inArrel] = await Promise.all([look(`_idmanager.${name}`), look(owner), arrelFor(name)]);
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
    arrel: inArrel,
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
  'GET /api/arrel': async () => {
    const current = settings.load();
    if (!arrel.configured(current)) return {paired: false};
    try {
      return {paired: true, zones: (await arrel.zones(current)).zones.map(z => z.name)};
    } catch (e) {
      return {paired: true, error: e.message};
    }
  },
  'POST /api/arrel/publish': body => publishToArrel(body),
  'POST /api/arrel/remove': body => removeFromArrel(body),
  'POST /api/test': body => startTest(body),
  'GET /api/nostr': () => nostrView(),
  'PUT /api/nostr': plain(async body => {
    signer.configure({name: body.name, names: body.names, relays: body.relays});
    return nostrView();
  }),
  'POST /api/nostr/key': plain(async body => {
    signer.setKey({generate: body.generate === true, nsec: body.nsec});
    return nostrView();
  }),
  'POST /api/nostr/key/remove': plain(async () => {
    signer.removeKey();
    return nostrView();
  }),
  'POST /api/nostr/key/export': () => ({nsec: signer.exportKey()}),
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
  'POST /api/passkeys': body => sendPasskey(body),
  'POST /api/test/verify': body => finishTest(body),
  'GET /api/nostr/info': () => signer.publicInfo(),
  'POST /api/nostr/approvals': plain(body => signer.newApproval({type: body.type, uri: body.uri})),
  'GET /api/nostr/approval': plain(body => signer.approvalView(body.id)),
  'POST /api/nostr/approve': plain(body => signer.approve(body.id, body.response)),
  'POST /api/nostr/deny': plain(body => {
    signer.deny(body.id);
    return {ok: true};
  }),
};

const admin = http.createServer(handler(adminRoutes, {'/': 'setup.html'}, {trusted: true}));
const pub = http.createServer(handler(publicRoutes, {'/': 'login.html', '/check': 'login.html'}, {trusted: false}));

admin.listen(ADMIN_PORT, () => console.log(`Clau setup on port ${ADMIN_PORT}`));
pub.listen(PUBLIC_PORT, () => console.log(`Clau sign-in pages on port ${PUBLIC_PORT} (host port ${HOST_PORT})`));
signer.start();

module.exports = {admin, pub, signer};
