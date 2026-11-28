'use strict';

// A guestbook you sign with your Handshake name: a small site that uses
// Login with Handshake the way any site would, to try out an ID manager such
// as Clau. It finds your ID manager through your name's _idmanager record, so
// it works with any ID manager, not only Clau.
//
// It's also a test bench: each sign-in can ask for version 1 or version 0 and
// require DNSSEC, and /debug shows what the last sign-in sent, received and
// checked. Node's standard library only; the verifier is Clau's lib/auth.js.
//
// Two listeners:
// - PORT: the guestbook, for Castell (or any HTTPS proxy) to publish at its name;
// - GUESTBOOK_ADMIN_PORT, if set: the setup page, behind the Umbrel login,
//   where you set that name and the resolver, and delete messages.
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');

// Clau's verifier, DNS client and Umbrel source check: copied next to this
// file in the image, read from the repository when run from a checkout
const LIB = fs.existsSync(path.join(__dirname, 'lib', 'auth.js')) ? path.join(__dirname, 'lib') : path.join(__dirname, '..', '..', 'docker', 'web', 'lib');
const auth = require(path.join(LIB, 'auth.js'));
const dns = require(path.join(LIB, 'dns.js'));
const {isTrustedSource} = require(path.join(LIB, 'source.js'));

const PORT = Number(process.env.PORT || 4800);
const ADMIN_PORT = Number(process.env.GUESTBOOK_ADMIN_PORT || 0);
// The port the guestbook has on the host (shown in the setup page; part of *.localhost origins)
const HOST_PORT = Number(process.env.GUESTBOOK_HOST_PORT || PORT);
const DATA = process.env.GUESTBOOK_DATA || path.join(__dirname, '.dev-data');
const SETTINGS_FILE = path.join(DATA, 'settings.json');
const MESSAGES_FILE = path.join(DATA, 'messages.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

const SIGN_IN_TTL = 10 * 60 * 1000;
const SESSION_TTL = 7 * 24 * 60 * 60 * 1000;
const MAX_MESSAGES = 500;
const MAX_TEXT = 280;
const MAX_BODY = 64 * 1024;
const HOST_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

// How a sign-in is asked for: what the request says, and what the site accepts
const MODES = {
  v1: {label: 'Version 1', version: 1, allowV0: false},
  either: {label: 'Version 1, or version 0 if that’s all the ID manager knows', version: 1, allowV0: true},
  v0: {label: 'Version 0 only, like the original library', version: 0, allowV0: true},
};

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// ---------- settings ----------

const readJson = (file, fallback) => {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    return fallback;
  }
};
function writeJson(file, value) {
  fs.mkdirSync(DATA, {recursive: true});
  fs.writeFileSync(`${file}.tmp`, JSON.stringify(value, null, 1));
  fs.renameSync(`${file}.tmp`, file);
}

const DEFAULTS = {
  // Where people open the guestbook, e.g. guestbook.galetaire
  hostname: process.env.GUESTBOOK_HOSTNAME || '',
  // A DNSSEC-validating Handshake resolver: Dit's DNS port on the Umbrel by default
  resolver: process.env.GUESTBOOK_RESOLVER || 'host.docker.internal:5300',
};
let settings = {...DEFAULTS, ...readJson(SETTINGS_FILE, {})};

// The guestbook's origin, which version 1 signatures are bound to: https://<hostname>,
// or for local testing at a *.localhost name (browsers treat it as secure), plain HTTP
function origin() {
  const host = settings.hostname;
  if (!host) return '';
  return /(^|\.)localhost$/.test(host) ? `http://${host}:${HOST_PORT}` : `https://${host}`;
}

// ---------- state ----------

// Sign-ins in progress, sessions and recent attempts live in memory: a restart
// signs everyone out. Messages are kept in DATA/messages.json.
const signIns = new Map(); // id -> {name, challenge, origin, mode, requireDnssec, attempt, expires}
const sessions = new Map(); // id -> {name, keyId, version, dnssec, userVerified, expires}
const attempts = new Map(); // id -> what /debug shows
let messages = readJson(MESSAGES_FILE, []);

function sweep() {
  const now = Date.now();
  for (const map of [signIns, sessions, attempts]) {
    for (const [id, item] of map) if (item.expires < now) map.delete(id);
  }
  // Keep the newest 100 attempts
  for (const id of [...attempts.keys()].slice(0, Math.max(0, attempts.size - 100))) attempts.delete(id);
}

const newId = () => crypto.randomBytes(18).toString('base64url');

// ---------- DNS ----------

// TXT lookups through the resolver, each one noted in the attempt for /debug
function lookupFor(attempt) {
  return async name => {
    const entry = {name, values: [], authenticated: false};
    attempt.lookups.push(entry);
    try {
      const response = await dns.query(settings.resolver, name, 'TXT');
      entry.values = response.answers.map(a => a.value);
      entry.authenticated = response.authenticated;
      entry.rcode = response.rcode;
    } catch (e) {
      entry.error = e.message;
      throw new HttpError(502, `The Handshake resolver didn’t answer (${e.message}).`);
    }
    return {values: entry.values, authenticated: entry.authenticated};
  };
}

// ---------- sign-in ----------

async function startSignIn(body, req, res) {
  sweep();
  const site = origin();
  if (!site) throw new HttpError(503, 'This guestbook isn’t set up yet.');
  const mode = MODES[body.mode] ? body.mode : 'v1';
  const attempt = {
    id: newId(), at: new Date().toISOString(), expires: Date.now() + SIGN_IN_TTL * 3,
    origin: site, mode, modeLabel: MODES[mode].label, requireDnssec: body.requireDnssec === true,
    name: String(body.name || '').trim().toLowerCase(), lookups: [],
  };
  attempts.set(attempt.id, attempt);
  setCookie(res, 'gb_attempt', attempt.id, SIGN_IN_TTL * 3);
  let request;
  try {
    request = await auth.newRequest({
      name: body.name, callbackUrl: `${site}/callback`, lookupTxt: lookupFor(attempt), version: MODES[mode].version,
    });
  } catch (e) {
    attempt.result = {ok: false, reason: e.message};
    throw e instanceof HttpError ? e : new HttpError(400, e.message === 'not a Handshake name' ? 'Enter a Handshake name, like galetaire.' : `Can’t sign in as ${attempt.name}: ${e.message}.`);
  }
  Object.assign(attempt, {name: request.name, challenge: request.challenge, idManager: request.idManager, requestUrl: request.url});
  const id = newId();
  signIns.set(id, {name: request.name, challenge: request.challenge, origin: site, mode, requireDnssec: attempt.requireDnssec, attempt: attempt.id, expires: Date.now() + SIGN_IN_TTL});
  setCookie(res, 'gb_signin', id, SIGN_IN_TTL);
  return {url: request.url};
}

async function finishSignIn(body, req, res) {
  const id = cookies(req).gb_signin;
  const signIn = id && signIns.get(id);
  // Single use: going back and sending the same response again fails here
  if (!signIn || signIn.expires < Date.now()) {
    throw new HttpError(400, 'No sign-in in progress here (it was already used, or it expired). Start again.');
  }
  signIns.delete(id);
  clearCookie(res, 'gb_signin');
  const attempt = attempts.get(signIn.attempt) || {lookups: []};
  const fragment = String(body.response || '');
  attempt.response = describeResponse(fragment, attempt);
  attempt.verifyLookupsFrom = attempt.lookups.length;
  let result;
  try {
    result = await auth.verifyResponse(fragment, {
      challenge: signIn.challenge, origin: signIn.origin, name: signIn.name, lookupTxt: lookupFor(attempt),
      allowV0: MODES[signIn.mode].allowV0, requireDnssec: signIn.requireDnssec,
    });
  } catch (e) {
    result = {ok: false, reason: e.message};
  }
  attempt.result = result;
  if (!result.ok) return result;
  const session = {
    name: result.name, keyId: result.keyId, version: result.version, dnssec: result.dnssec,
    userVerified: result.userVerified, at: new Date().toISOString(), expires: Date.now() + SESSION_TTL,
  };
  const sid = newId();
  sessions.set(sid, session);
  setCookie(res, 'gb_session', sid, SESSION_TTL);
  return {ok: true, user: publicUser(session)};
}

// The response decoded, for /debug: what the ID manager sent back
function describeResponse(fragment, attempt) {
  const text = fragment.replace(/^#/, '');
  const flags = authData => (authData.length > 32
    ? {userPresent: !!(authData[32] & 0x01), userVerified: !!(authData[32] & 0x04)} : {});
  try {
    if (text.startsWith('hns-login=')) {
      const res = JSON.parse(Buffer.from(text.slice('hns-login='.length), 'base64url').toString('utf8'));
      const bytes = key => Buffer.from(String(res[key] || ''), 'base64url');
      const clientData = JSON.parse(bytes('clientDataJSON').toString('utf8'));
      const name = String(res.name || '').toLowerCase();
      const fields = {name, origin: attempt.origin, challenge: attempt.challenge, time: res.time};
      return {
        version: 1, name, time: res.time, keyId: res.keyId, clientData, ...flags(bytes('authenticatorData')),
        signedText: auth.v1Binding(fields),
        expectedChallenge: Buffer.from(auth.v1Challenge(fields)).toString('base64url'),
      };
    }
    const res = auth.parseResponse(text);
    return {
      version: 0, name: res.domain, strategy: res.strategy, deviceId: res.prefix,
      clientData: JSON.parse(res.clientDataJSON.toString('utf8')), ...flags(res.authenticatorData),
      expectedChallenge: Buffer.from(attempt.challenge || '', 'latin1').toString('base64url'),
    };
  } catch (e) {
    return {error: 'The response can’t be read.', raw: text.slice(0, 500)};
  }
}

const publicUser = s => ({name: s.name, keyId: s.keyId, version: s.version, dnssec: s.dnssec, userVerified: s.userVerified, at: s.at});

function currentSession(req) {
  const session = sessions.get(cookies(req).gb_session || '');
  return session && session.expires > Date.now() ? session : null;
}

// ---------- guestbook ----------

function state(body, req) {
  const session = currentSession(req);
  return {
    origin: origin(), resolver: settings.resolver,
    modes: Object.fromEntries(Object.entries(MODES).map(([k, m]) => [k, m.label])),
    user: session ? publicUser(session) : null,
    messages: messages.slice(-100).reverse(),
  };
}

function postMessage(body, req) {
  const session = currentSession(req);
  if (!session) throw new HttpError(401, 'Sign in to sign the guestbook.');
  const text = String(body.text || '').trim().replace(/\s+/g, ' ');
  if (!text) throw new HttpError(400, 'Write something first.');
  if ([...text].length > MAX_TEXT) throw new HttpError(400, `Keep it under ${MAX_TEXT} characters.`);
  messages.push({
    id: newId(), name: session.name, keyId: session.keyId, version: session.version, dnssec: session.dnssec,
    text, at: new Date().toISOString(),
  });
  messages = messages.slice(-MAX_MESSAGES);
  writeJson(MESSAGES_FILE, messages);
  return state(body, req);
}

function signOut(body, req, res) {
  sessions.delete(cookies(req).gb_session || '');
  clearCookie(res, 'gb_session');
  return state({}, {headers: {}});
}

function lastAttempt(body, req) {
  const attempt = attempts.get(cookies(req).gb_attempt || '');
  if (!attempt) return {attempt: null};
  const {expires, ...rest} = attempt;
  return {attempt: rest};
}

// ---------- setup (admin) ----------

const settingsView = () => ({...settings, origin: origin(), hostPort: HOST_PORT, messages: [...messages].reverse()});

function saveSettings(body) {
  const hostname = String(body.hostname ?? settings.hostname).trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/.]+$/, '');
  if (hostname && !HOST_RE.test(hostname)) throw new HttpError(400, 'Enter a name under one of yours, such as guestbook.galetaire, without https://.');
  const resolver = String(body.resolver ?? settings.resolver).trim();
  try {
    if (!/^https:\/\//i.test(resolver)) dns.parseServer(resolver);
  } catch (e) {
    throw new HttpError(400, 'Enter the resolver as host:port (e.g. host.docker.internal:5300) or an https:// DNS-over-HTTPS URL.');
  }
  if (hostname !== settings.hostname) {
    // Sessions and sign-ins belong to the old address
    signIns.clear();
    sessions.clear();
  }
  settings = {hostname, resolver};
  writeJson(SETTINGS_FILE, settings);
  return settingsView();
}

function deleteMessage(body) {
  messages = messages.filter(m => m.id !== String(body.id || ''));
  writeJson(MESSAGES_FILE, messages);
  return settingsView();
}

// ---------- HTTP ----------

function cookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const at = part.indexOf('=');
    if (at > 0) out[part.slice(0, at).trim()] = part.slice(at + 1).trim();
  }
  return out;
}

function setCookie(res, name, value, maxAge) {
  // Lax: the cookie comes along when the ID manager sends you back to /callback
  const secure = origin().startsWith('https:') ? '; Secure' : '';
  const cookie = `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(maxAge / 1000)}${secure}`;
  res.setHeader('Set-Cookie', [...[].concat(res.getHeader('Set-Cookie') || []), cookie]);
}
const clearCookie = (res, name) => setCookie(res, name, '', 0);

function readBody(req) {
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
      try {
        resolve(size ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch (e) {
        reject(new HttpError(400, 'Invalid JSON.'));
      }
    });
    req.on('error', reject);
  });
}

const HEADERS = {
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};
const TYPES = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml'};

function send(res, status, body, type = 'application/json; charset=utf-8') {
  res.writeHead(status, {...HEADERS, 'Content-Type': type, 'Cache-Control': 'no-store'});
  res.end(type.startsWith('application/json') ? JSON.stringify(body) : body);
}

function sendFile(res, file) {
  const full = path.join(PUBLIC_DIR, file);
  if (!full.startsWith(PUBLIC_DIR + path.sep) || !fs.existsSync(full) || !fs.statSync(full).isFile()) {
    return send(res, 404, 'Not found', 'text/plain; charset=utf-8');
  }
  res.writeHead(200, {...HEADERS, 'Content-Type': TYPES[path.extname(full)] || 'application/octet-stream', 'Cache-Control': 'no-cache'});
  fs.createReadStream(full).pipe(res);
}

function handler(routes, pages, {trusted}) {
  return async (req, res) => {
    try {
      if (trusted && !(await isTrustedSource(req.socket.remoteAddress))) {
        return send(res, 403, 'Open the guestbook’s setup from your Umbrel.', 'text/plain; charset=utf-8');
      }
      const url = new URL(req.url, 'http://localhost');
      const route = routes[`${req.method} ${url.pathname}`];
      if (route) {
        // A custom header: other sites can't send it without CORS, which this server never allows
        if (req.method !== 'GET' && req.headers['x-guestbook'] !== '1') throw new HttpError(403, 'Missing X-Guestbook header.');
        const body = req.method === 'GET' ? {} : await readBody(req);
        return send(res, 200, await route(body, req, res));
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, {error: 'Method not allowed.'});
      if (pages[url.pathname]) return sendFile(res, pages[url.pathname]);
      if (/^\/assets\/[\w.-]+$/.test(url.pathname)) return sendFile(res, url.pathname.slice(1));
      return send(res, 404, 'Not found', 'text/plain; charset=utf-8');
    } catch (e) {
      const status = e.status || 500;
      if (status === 500) console.error(e);
      return send(res, status, {error: status === 500 ? 'Something went wrong; see the guestbook’s log.' : e.message});
    }
  };
}

const publicRoutes = {
  'GET /api/state': state,
  'GET /api/attempt': lastAttempt,
  'POST /api/sign-in': startSignIn,
  'POST /api/sign-in/finish': finishSignIn,
  'POST /api/sign-out': signOut,
  'POST /api/messages': postMessage,
};
const adminRoutes = {
  'GET /api/settings': () => settingsView(),
  'PUT /api/settings': body => saveSettings(body),
  'POST /api/messages/delete': body => deleteMessage(body),
};

const pub = http.createServer(handler(publicRoutes, {'/': 'index.html', '/callback': 'index.html', '/debug': 'index.html'}, {trusted: false}));
pub.listen(PORT, () => console.log(`Guestbook on port ${PORT} (host port ${HOST_PORT}), at ${origin() || 'no address yet'}, resolver ${settings.resolver}`));

let admin = null;
if (ADMIN_PORT) {
  admin = http.createServer(handler(adminRoutes, {'/': 'setup.html'}, {trusted: true}));
  admin.listen(ADMIN_PORT, () => console.log(`Guestbook setup on port ${ADMIN_PORT}`));
}

module.exports = {pub, admin};
