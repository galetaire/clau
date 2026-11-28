'use strict';

// "Login with Handshake", WebAuthn strategy, in two versions:
// - version 0, as htools-org/handshake-login defines it;
// - version 1 (PROTOCOL-V1.md), which binds each signature to the site that
//   asked, its challenge and the time, and takes the key from DNS.
// Both use the same records, so a passkey published once works for both:
//   _idmanager.<name>          TXT "v=0;url=https://<ID manager>"
//   <prefix>._auth.<name>      TXT "v=0;fingerprint=<hex>;keyId=<b64>;pubKey=<b64>"
// where prefix = first 16 hex of sha256(<name> + <ID manager hostname>).
//
// verifyResponse() is a reference verifier for sites (Clau's own test page
// uses it). For version 0 it also checks what the original library leaves
// out: the assertion type, the ID manager's origin and RP ID, the user
// presence flag, and every _auth record rather than only the first.
const crypto = require('crypto');

const sha256 = data => crypto.createHash('sha256').update(data).digest();
const sha256hex = text => sha256(Buffer.from(text, 'utf8')).toString('hex');
const b64url = buf => Buffer.from(buf).toString('base64url');
// The library's btoa/atob on "binary strings": one byte per character
const fromBinaryB64 = text => Buffer.from(String(text || ''), 'base64');
const binaryText = text => fromBinaryB64(text).toString('latin1');
// keyId as published (standard base64, no padding), from any base64 form
const keyIdForm = text => Buffer.from(String(text || ''), 'base64').toString('base64').replace(/=+$/, '');

const NAME_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

const prefix = (name, idManagerHost) => sha256hex(name.toLowerCase() + idManagerHost).slice(0, 16);
const authOwner = (name, idManagerHost) => `${prefix(name, idManagerHost)}._auth.${name.toLowerCase()}`;

// "a=1;b=2" into {a: '1', b: '2'} (values keep any further "=")
function parseRecord(value) {
  const fields = {};
  for (const part of String(value).replace(/^"|"$/g, '').split(';')) {
    const at = part.indexOf('=');
    if (at > 0) fields[part.slice(0, at).trim()] = part.slice(at + 1).trim();
  }
  return fields;
}

// A public key in the PEM form the library hashes for the fingerprint
function pemFromSpki(spki) {
  const key = crypto.createPublicKey({key: Buffer.from(spki), format: 'der', type: 'spki'});
  const der = key.export({format: 'der', type: 'spki'});
  return `-----BEGIN PUBLIC KEY-----\n${der.toString('base64')}\n-----END PUBLIC KEY-----`;
}

const spkiFromPem = pem => Buffer.from(pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, ''), 'base64');

const idManagerRecord = url => `v=0;url=${url.replace(/\/+$/, '')}`;

function authRecord({fingerprint, keyId, pubKey}) {
  return `v=0;fingerprint=${fingerprint};keyId=${keyId.replace(/=+$/, '')};pubKey=${pubKey.replace(/=+$/, '')}`;
}

// A published _auth value, for showing it: its credential ID, fingerprint, and
// whether its key is readable and matches its fingerprint.
function inspectAuthRecord(value) {
  const r = parseRecord(value);
  const passkey = {value: String(value), keyId: r.keyId || '', fingerprint: r.fingerprint || ''};
  if (!r.keyId || !r.pubKey || !r.fingerprint) return {...passkey, status: 'incomplete'};
  try {
    const pem = pemFromSpki(Buffer.from(r.pubKey, 'base64'));
    return {...passkey, status: sha256hex(pem) === r.fingerprint ? 'ok' : 'inconsistent'};
  } catch (e) {
    return {...passkey, status: 'unreadable'};
  }
}

// ---------- version 1 ----------

const V1_TAG = 'hns-login/1';
const V1_FRAGMENT = 'hns-login=';
// Printable ASCII without spaces, so the binding below can't be ambiguous
const CHALLENGE_RE = /^[\x21-\x7e]{16,256}$/;
const MAX_AGE = 300;

// What a version 1 passkey signs: WebAuthn's challenge is the SHA-256 of this
const v1Binding = ({name, origin, challenge, time}) => `${V1_TAG}\n${name}\n${origin}\n${challenge}\n${time}`;
const v1Challenge = fields => sha256(Buffer.from(v1Binding(fields), 'utf8'));

// The URL a site sends the user to. It carries version 0's parameters, so an
// ID manager that only knows version 0 still signs (a version 0 response),
// plus v=1 for ID managers that know version 1.
function requestUrl({idManagerUrl, name, challenge, callbackUrl, version = 1}) {
  const b64 = text => Buffer.from(text, 'latin1').toString('base64');
  const base = String(idManagerUrl).replace(/\/+$/, '');
  return `${base}/#/login?state=${b64(challenge)}&id=${b64(name)}&callbackUrl=${b64(callbackUrl)}${version >= 1 ? '&v=1' : ''}`;
}

// Starts a sign-in: finds the name's ID manager and makes a challenge.
// The site keeps {name, challenge} (e.g. in its session) to verify the response.
// version 0 leaves out v=1, to test how a site on the original library behaves.
async function newRequest({name, callbackUrl, lookupTxt, version = 1}) {
  name = String(name || '').trim().toLowerCase().replace(/\.$/, '');
  if (!NAME_RE.test(name)) throw new Error('not a Handshake name');
  const manager = await idManager(name, txtLookup(lookupTxt));
  if (manager.error) throw new Error(manager.error);
  // Hex: ID managers on the original library fail on some base64 challenges (README)
  const challenge = crypto.randomBytes(24).toString('hex');
  return {name, challenge, idManager: manager.origin, url: requestUrl({idManagerUrl: manager.origin, name, challenge, callbackUrl, version})};
}

// ---------- shared checks ----------

// lookupTxt may return [values] or {values, authenticated}; this keeps track
// of whether every answer was DNSSEC-validated.
function txtLookup(lookupTxt) {
  const lookup = async name => {
    const answer = await lookupTxt(name);
    const {values, authenticated} = Array.isArray(answer) ? {values: answer, authenticated: undefined} : answer;
    if (authenticated !== true) lookup.validated = false;
    return values || [];
  };
  lookup.validated = true;
  return lookup;
}

// The ID manager a name uses, and so the origin and RP ID its assertions carry
async function idManager(name, lookup) {
  const managers = (await lookup(`_idmanager.${name}`)).map(parseRecord).filter(r => r.v === '0' && r.url);
  if (!managers.length) return {error: `${name} has no _idmanager record`};
  try {
    const origin = new URL(managers[0].url).origin;
    if (origin === 'null') throw new Error('opaque origin');
    return {origin, rpId: new URL(origin).hostname};
  } catch (e) {
    return {error: 'the _idmanager record has no valid URL'};
  }
}

function checkAuthData(authData, rpId, {requireUv}) {
  if (authData.length < 37) return 'authenticatorData is too short';
  if (!authData.subarray(0, 32).equals(sha256(Buffer.from(rpId)))) return 'the passkey belongs to another site (RP ID)';
  if (!(authData[32] & 0x01)) return 'the authenticator did not confirm user presence';
  if (requireUv && !(authData[32] & 0x04)) return 'the authenticator did not verify the user (fingerprint, face or PIN)';
  return '';
}

function checkSignature(pem, authData, clientDataJSON, signature) {
  try {
    return crypto.verify('sha256', Buffer.concat([authData, sha256(clientDataJSON)]), {key: crypto.createPublicKey(pem), dsaEncoding: 'der'}, signature);
  } catch (e) {
    return false;
  }
}

function readClientData(buf) {
  try {
    return JSON.parse(buf.toString('utf8'));
  } catch (e) {
    return null;
  }
}

// The _auth records for a name at this ID manager, as {fingerprint, keyId, pubKey}
async function authRecords(name, rpId, lookup) {
  const owner = authOwner(name, rpId);
  return {owner, records: (await lookup(owner)).map(parseRecord).filter(r => r.v === '0' && r.fingerprint)};
}

// ---------- version 1 verification ----------

function parseV1(text) {
  const res = JSON.parse(Buffer.from(text.slice(V1_FRAGMENT.length), 'base64url').toString('utf8'));
  const bytes = key => Buffer.from(String(res[key] || ''), 'base64url');
  return {
    v: res.v,
    name: String(res.name || '').toLowerCase(),
    time: res.time,
    keyId: String(res.keyId || ''),
    clientDataJSON: bytes('clientDataJSON'),
    authenticatorData: bytes('authenticatorData'),
    signature: bytes('signature'),
  };
}

async function verifyV1(text, {challenge, origin, lookup, maxAge, now}) {
  let res;
  try {
    res = parseV1(text);
  } catch (e) {
    return {ok: false, reason: 'the response is not readable'};
  }
  if (res.v !== 1) return {ok: false, reason: `unsupported version ${JSON.stringify(res.v)}`};
  if (!NAME_RE.test(res.name)) return {ok: false, reason: 'no name in the response'};
  if (!Number.isSafeInteger(res.time)) return {ok: false, reason: 'no time in the response'};
  if (Math.abs(now / 1000 - res.time) > maxAge) return {ok: false, reason: 'the response is too old (or this server\'s clock is off)'};

  const manager = await idManager(res.name, lookup);
  if (manager.error) return {ok: false, reason: manager.error};

  const clientData = readClientData(res.clientDataJSON);
  if (!clientData) return {ok: false, reason: 'clientDataJSON is not JSON'};
  if (clientData.type !== 'webauthn.get') return {ok: false, reason: 'not a WebAuthn sign-in assertion'};
  if (clientData.origin !== manager.origin) return {ok: false, reason: `signed at ${clientData.origin}, not at the name's ID manager ${manager.origin}`};
  if (clientData.crossOrigin === true) return {ok: false, reason: 'signed inside a frame from another site'};
  const expected = b64url(v1Challenge({name: res.name, origin, challenge, time: res.time}));
  if (clientData.challenge !== expected) return {ok: false, reason: `the signature is for another site or another challenge, not ${origin}`};

  const authError = checkAuthData(res.authenticatorData, manager.rpId, {requireUv: true});
  if (authError) return {ok: false, reason: authError};

  // The key comes from DNS, found by the credential ID: every passkey counts
  const {owner, records} = await authRecords(res.name, manager.rpId, lookup);
  if (!records.length) return {ok: false, reason: `no _auth record at ${owner}`};
  const keyId = keyIdForm(Buffer.from(res.keyId, 'base64url').toString('base64'));
  const record = records.find(r => keyIdForm(r.keyId) === keyId);
  if (!record) return {ok: false, reason: 'the passkey is not in the name\'s _auth records'};
  let pem;
  try {
    pem = pemFromSpki(Buffer.from(record.pubKey, 'base64'));
  } catch (e) {
    return {ok: false, reason: `the record at ${owner} has an unreadable key`};
  }
  if (sha256hex(pem) !== record.fingerprint) return {ok: false, reason: `the record at ${owner} is inconsistent (its fingerprint doesn't match its key)`};
  if (!checkSignature(pem, res.authenticatorData, res.clientDataJSON, res.signature)) return {ok: false, reason: 'the signature is not valid'};
  return {ok: true, version: 1, name: res.name, keyId: record.keyId, userVerified: true};
}

// ---------- version 0 verification ----------

// The response as the ID manager puts it in the callback URL's fragment:
// base64(JSON of base64 fields). Returns the decoded fields.
function parseResponse(fragment) {
  const outer = JSON.parse(binaryText(String(fragment).replace(/^#/, '')));
  const field = key => (outer[key] === undefined ? undefined : binaryText(outer[key]));
  return {
    domain: (field('domain') || '').toLowerCase(),
    prefix: field('deviceId') || '',
    publicKey: field('publicKey') || '',
    strategy: field('strategy') || '',
    signed: fromBinaryB64(outer.signed),
    clientDataJSON: fromBinaryB64(outer.clientDataJSON),
    authenticatorData: fromBinaryB64(outer.authenticatorData),
  };
}

async function verifyV0(text, {challenge, lookup}) {
  let res;
  try {
    res = parseResponse(text);
  } catch (e) {
    return {ok: false, reason: 'the response is not readable'};
  }
  if (res.strategy !== 'WebAuthnStrategy') return {ok: false, reason: `unsupported strategy "${res.strategy}"`};
  if (!NAME_RE.test(res.domain)) return {ok: false, reason: 'no name in the response'};

  const manager = await idManager(res.domain, lookup);
  if (manager.error) return {ok: false, reason: manager.error};

  const clientData = readClientData(res.clientDataJSON);
  if (!clientData) return {ok: false, reason: 'clientDataJSON is not JSON'};
  if (clientData.type !== 'webauthn.get') return {ok: false, reason: 'not a WebAuthn sign-in assertion'};
  if (clientData.challenge !== b64url(Buffer.from(challenge, 'latin1'))) return {ok: false, reason: 'the challenge does not match'};
  if (clientData.origin !== manager.origin) return {ok: false, reason: `signed at ${clientData.origin}, not at the name's ID manager ${manager.origin}`};

  const authError = checkAuthData(res.authenticatorData, manager.rpId, {requireUv: false});
  if (authError) return {ok: false, reason: authError};

  // The key must be in one of the name's _auth records for this ID manager
  if (res.prefix !== prefix(res.domain, manager.rpId)) return {ok: false, reason: 'the device prefix does not match this ID manager'};
  let pem;
  try {
    pem = pemFromSpki(spkiFromPem(res.publicKey));
  } catch (e) {
    return {ok: false, reason: 'the public key is not readable'};
  }
  const {owner, records} = await authRecords(res.domain, manager.rpId, lookup);
  if (!records.length) return {ok: false, reason: `no _auth record at ${owner}`};
  const record = records.find(r => r.fingerprint === sha256hex(pem));
  if (!record) return {ok: false, reason: 'the key is not in the name\'s _auth records'};
  if (!checkSignature(pem, res.authenticatorData, res.clientDataJSON, res.signed)) return {ok: false, reason: 'the signature is not valid'};
  return {ok: true, version: 0, name: res.domain, keyId: (record.keyId || '').replace(/=+$/, ''), userVerified: !!(res.authenticatorData[32] & 0x04)};
}

// ---------- entry point ----------

// Checks a response against the request the site made.
//   fragment     the callback URL's fragment
//   challenge    the challenge the site put in the request
//   origin       the site's own origin (https://example), what version 1 binds to
//   name         optional: the name the site asked for; another name fails
//   lookupTxt    name -> [values] or {values, authenticated}, through a
//                DNSSEC-validating Handshake resolver
//   allowV0      accept version 0 responses, which aren't bound to the site
//   requireDnssec  fail unless every answer was DNSSEC-validated (the AD flag)
// Returns {ok: true, version, name, dnssec} or {ok: false, reason}.
async function verifyResponse(fragment, {challenge, origin, name, lookupTxt, allowV0 = false, requireDnssec = false, maxAge = MAX_AGE, now = Date.now()}) {
  const text = String(fragment || '').replace(/^#/, '');
  const lookup = txtLookup(lookupTxt);
  let result;
  if (text.startsWith(V1_FRAGMENT)) {
    let siteOrigin;
    try {
      siteOrigin = new URL(origin).origin;
    } catch (e) {
      return {ok: false, reason: 'the verifier needs the site\'s origin (e.g. https://example) for version 1'};
    }
    result = await verifyV1(text, {challenge: String(challenge), origin: siteOrigin, lookup, maxAge, now});
  } else if (!allowV0) {
    return {ok: false, reason: 'a version 0 response, which isn\'t tied to this site; this site needs an ID manager that supports version 1'};
  } else {
    result = await verifyV0(text, {challenge: String(challenge), lookup});
  }
  if (!result.ok) return result;
  if (name && result.name !== String(name).toLowerCase()) return {ok: false, reason: `signed in as ${result.name}, not ${name}`};
  if (requireDnssec && !lookup.validated) return {ok: false, reason: 'the resolver did not validate the records with DNSSEC'};
  return {...result, dnssec: lookup.validated};
}

module.exports = {
  sha256hex, prefix, authOwner, parseRecord, pemFromSpki, spkiFromPem,
  idManagerRecord, authRecord, parseResponse, verifyResponse,
  inspectAuthRecord, V1_TAG, CHALLENGE_RE, v1Binding, v1Challenge, requestUrl, newRequest,
};
