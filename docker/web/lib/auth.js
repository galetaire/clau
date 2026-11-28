'use strict';

// "Login with Handshake", version 0, as htools-org/handshake-login defines it,
// WebAuthn strategy. Records:
//   _idmanager.<name>          TXT "v=0;url=https://<ID manager>"
//   <prefix>._auth.<name>      TXT "v=0;fingerprint=<hex>;keyId=<b64>;pubKey=<b64>"
// where prefix = first 16 hex of sha256(<name> + <ID manager hostname>).
//
// verifyResponse() is a reference verifier for sites (Clau's own test page
// uses it). It checks everything the original library checks, and also what it
// leaves out: the assertion type, the ID manager's origin and RP ID, the user
// presence flag, and every _auth record rather than only the first.
const crypto = require('crypto');

const sha256 = data => crypto.createHash('sha256').update(data).digest();
const sha256hex = text => sha256(Buffer.from(text, 'utf8')).toString('hex');
const b64url = buf => Buffer.from(buf).toString('base64url');
// The library's btoa/atob on "binary strings": one byte per character
const fromBinaryB64 = text => Buffer.from(String(text || ''), 'base64');
const binaryText = text => fromBinaryB64(text).toString('latin1');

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

// Checks a response against the challenge the site issued.
//   lookupTxt(name) -> [values]  (through a DNSSEC-validating Handshake resolver)
//   challenge                    the challenge string the site put in the request
// Returns {ok: true, name} or {ok: false, reason}.
async function verifyResponse(fragment, {challenge, lookupTxt}) {
  let res;
  try {
    res = parseResponse(fragment);
  } catch (e) {
    return {ok: false, reason: 'the response is not readable'};
  }
  if (res.strategy !== 'WebAuthnStrategy') return {ok: false, reason: `unsupported strategy "${res.strategy}"`};
  if (!/^[a-z0-9][a-z0-9.-]*$/.test(res.domain)) return {ok: false, reason: 'no name in the response'};

  // The ID manager this name uses, and so the origin and RP ID the assertion must carry
  const managers = (await lookupTxt(`_idmanager.${res.domain}`)).map(parseRecord).filter(r => r.v === '0' && r.url);
  if (!managers.length) return {ok: false, reason: `${res.domain} has no _idmanager record`};
  let origin;
  try {
    origin = new URL(managers[0].url).origin;
  } catch (e) {
    return {ok: false, reason: 'the _idmanager record has no valid URL'};
  }
  const rpId = new URL(origin).hostname;

  let clientData;
  try {
    clientData = JSON.parse(res.clientDataJSON.toString('utf8'));
  } catch (e) {
    return {ok: false, reason: 'clientDataJSON is not JSON'};
  }
  if (clientData.type !== 'webauthn.get') return {ok: false, reason: 'not a WebAuthn sign-in assertion'};
  if (clientData.challenge !== b64url(Buffer.from(challenge, 'latin1'))) return {ok: false, reason: 'the challenge does not match'};
  if (clientData.origin !== origin) return {ok: false, reason: `signed at ${clientData.origin}, not at the name's ID manager ${origin}`};

  const authData = res.authenticatorData;
  if (authData.length < 37) return {ok: false, reason: 'authenticatorData is too short'};
  if (!authData.subarray(0, 32).equals(sha256(Buffer.from(rpId)))) return {ok: false, reason: 'the passkey belongs to another site (RP ID)'};
  if (!(authData[32] & 0x01)) return {ok: false, reason: 'the authenticator did not confirm user presence'};

  // The key must be in one of the name's _auth records for this ID manager
  if (res.prefix !== prefix(res.domain, rpId)) return {ok: false, reason: 'the device prefix does not match this ID manager'};
  let pem;
  try {
    pem = pemFromSpki(spkiFromPem(res.publicKey));
  } catch (e) {
    return {ok: false, reason: 'the public key is not readable'};
  }
  const fingerprint = sha256hex(pem);
  const records = (await lookupTxt(`${res.prefix}._auth.${res.domain}`)).map(parseRecord).filter(r => r.v === '0');
  if (!records.length) return {ok: false, reason: `no _auth record at ${res.prefix}._auth.${res.domain}`};
  if (!records.some(r => r.fingerprint === fingerprint)) return {ok: false, reason: 'the key is not in the name\'s _auth records'};

  const signedData = Buffer.concat([authData, sha256(res.clientDataJSON)]);
  const key = crypto.createPublicKey(pem);
  let valid = false;
  try {
    valid = crypto.verify('sha256', signedData, {key, dsaEncoding: 'der'}, res.signed);
  } catch (e) {
    valid = false;
  }
  if (!valid) return {ok: false, reason: 'the signature is not valid'};
  return {ok: true, name: res.domain, userVerified: !!(authData[32] & 0x04)};
}

module.exports = {
  sha256hex, prefix, authOwner, parseRecord, pemFromSpki, spkiFromPem,
  idManagerRecord, authRecord, parseResponse, verifyResponse,
};
