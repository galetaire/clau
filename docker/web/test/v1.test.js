'use strict';

// Version 1 (PROTOCOL-V1.md). The responses are built by the sign-in page's own
// code (public/assets/clau.js, run here with Node's WebCrypto) and checked by
// lib/auth.js, so the browser and server halves can't drift apart.
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const {test} = require('node:test');
const auth = require('../lib/auth');

const Clau = vm.runInThisContext(`${fs.readFileSync(path.join(__dirname, '..', 'public', 'assets', 'clau.js'), 'utf8')}\n;Clau`);

const HOST = 'id.galetaire';
const MANAGER = `https://${HOST}`;
const NAME = 'galetaire';
const SITE = 'https://shop.example';
const sha = data => crypto.createHash('sha256').update(data).digest();

function passkey() {
  const {publicKey, privateKey} = crypto.generateKeyPairSync('ec', {namedCurve: 'P-256'});
  const pem = auth.pemFromSpki(publicKey.export({format: 'der', type: 'spki'}));
  const rawId = crypto.randomBytes(20);
  const record = auth.authRecord({fingerprint: auth.sha256hex(pem), keyId: rawId.toString('base64'), pubKey: pem.split('\n')[1]});
  return {privateKey, rawId, record};
}

function setup({authenticated = true} = {}) {
  const keys = [passkey()];
  const zone = {
    [`_idmanager.${NAME}`]: [auth.idManagerRecord(MANAGER)],
    [auth.authOwner(NAME, HOST)]: keys.map(k => k.record),
  };
  const lookupTxt = async name => ({values: zone[name] || [], authenticated});
  return {keys, zone, lookupTxt};
}

// What the sign-in page does, with a software authenticator in place of navigator.credentials
async function browserSign(key, {challenge, site = SITE, name = NAME, time = Math.floor(Date.now() / 1000),
  origin = MANAGER, rpId = HOST, flags = 0x05, type = 'webauthn.get', crossOrigin = false}) {
  const webauthnChallenge = await Clau.v1Challenge({name, origin: site, challenge, time});
  const clientDataJSON = Buffer.from(JSON.stringify({type, challenge: Clau.b64url(webauthnChallenge), origin, crossOrigin}));
  const authenticatorData = Buffer.concat([sha(rpId), Buffer.from([flags, 0, 0, 0, 7])]);
  const signature = crypto.sign('sha256', Buffer.concat([authenticatorData, sha(clientDataJSON)]), key.privateKey);
  return Clau.v1Fragment({name, time, assertion: {rawId: key.rawId, response: {clientDataJSON, authenticatorData, signature}}});
}

const CHALLENGE = crypto.randomBytes(24).toString('base64url');

test('the browser and the server compute the same binding', async () => {
  const fields = {name: NAME, origin: SITE, challenge: CHALLENGE, time: 1790000000};
  assert.deepEqual(Buffer.from(await Clau.v1Challenge(fields)), auth.v1Challenge(fields));
  assert.equal(auth.v1Binding(fields), `hns-login/1\n${NAME}\n${SITE}\n${CHALLENGE}\n1790000000`);
  assert.ok(Clau.CHALLENGE_RE.test(CHALLENGE) && auth.CHALLENGE_RE.test(CHALLENGE));
  assert.ok(!auth.CHALLENGE_RE.test('has a space in it, sixteen+'));
});

test('a genuine version 1 sign-in verifies, with the key from DNS', async () => {
  const {keys, lookupTxt} = setup();
  const fragment = await browserSign(keys[0], {challenge: CHALLENGE});
  assert.match(fragment, /^hns-login=[A-Za-z0-9_-]+$/);
  const result = await auth.verifyResponse(`#${fragment}`, {challenge: CHALLENGE, origin: `${SITE}/login/callback`, name: NAME, lookupTxt});
  assert.deepEqual(result, {ok: true, version: 1, name: NAME, keyId: keys[0].rawId.toString('base64').replace(/=+$/, ''), userVerified: true, dnssec: true});
});

test('every published passkey works', async () => {
  const {keys, zone, lookupTxt} = setup();
  const second = passkey();
  zone[auth.authOwner(NAME, HOST)].push(second.record);
  const result = await auth.verifyResponse(await browserSign(second, {challenge: CHALLENGE}), {challenge: CHALLENGE, origin: SITE, lookupTxt});
  assert.equal(result.ok, true, result.reason);
  assert.equal((await auth.verifyResponse(await browserSign(keys[0], {challenge: CHALLENGE}), {challenge: CHALLENGE, origin: SITE, lookupTxt})).ok, true);
});

test('a signature made for another site fails, and so do other forgeries', async () => {
  const {keys, zone, lookupTxt} = setup();
  const key = keys[0];
  const verify = async (fragment, opts = {}) => auth.verifyResponse(fragment, {challenge: CHALLENGE, origin: SITE, lookupTxt, ...opts});
  const reason = async (fragment, opts) => (await verify(fragment, opts)).reason;

  // The relay attack version 0 can't stop: evil.example forwards shop.example's
  // challenge, the user signs at evil.example's request, evil.example replays it.
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE, site: 'https://evil.example'})), /another site or another challenge/);
  assert.match(await reason(await browserSign(key, {challenge: 'another-challenge-0123456789'})), /another challenge/);
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE, time: Math.floor(Date.now() / 1000) - 3600})), /too old/);
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE, flags: 0x01})), /verify the user/);
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE, flags: 0x04})), /presence/);
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE, rpId: 'evil.example'})), /RP ID/);
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE, origin: 'https://evil.example'})), /not at the name's ID manager/);
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE, type: 'webauthn.create'})), /assertion/);
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE, crossOrigin: true})), /frame/);
  assert.match(await reason(await browserSign(passkey(), {challenge: CHALLENGE})), /not in the name's _auth records/);
  // Another key, claiming a published credential ID
  assert.match(await reason(await browserSign({...passkey(), rawId: key.rawId}, {challenge: CHALLENGE})), /signature is not valid/);
  // The site asked for another name
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE}), {name: 'someoneelse'}), /not someoneelse/);
  // The site didn't say who it is
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE}), {origin: undefined}), /site's origin/);
  // A record whose fingerprint doesn't match its key
  const owner = auth.authOwner(NAME, HOST);
  zone[owner] = [zone[owner][0].replace(/fingerprint=[0-9a-f]{4}/, 'fingerprint=0000')];
  assert.match(await reason(await browserSign(key, {challenge: CHALLENGE})), /inconsistent/);
  assert.match(await reason('hns-login=!!!'), /not readable/);
});

test('version 0 responses are refused unless the site allows them', async () => {
  const {lookupTxt} = setup();
  const v0 = Buffer.from(JSON.stringify({strategy: Buffer.from('WebAuthnStrategy').toString('base64')})).toString('base64');
  assert.match((await auth.verifyResponse(v0, {challenge: CHALLENGE, origin: SITE, lookupTxt})).reason, /version 0/);
  assert.doesNotMatch((await auth.verifyResponse(v0, {challenge: CHALLENGE, origin: SITE, lookupTxt, allowV0: true})).reason, /version 0/);
});

test('DNSSEC: reported, and required when asked', async () => {
  const {keys, lookupTxt} = setup({authenticated: false});
  const fragment = await browserSign(keys[0], {challenge: CHALLENGE});
  const loose = await auth.verifyResponse(fragment, {challenge: CHALLENGE, origin: SITE, lookupTxt});
  assert.equal(loose.ok, true);
  assert.equal(loose.dnssec, false);
  const strict = await auth.verifyResponse(fragment, {challenge: CHALLENGE, origin: SITE, lookupTxt, requireDnssec: true});
  assert.match(strict.reason, /DNSSEC/);
  // Plain arrays (no AD flag known) count as not validated
  const arrays = async name => (await lookupTxt(name)).values;
  assert.equal((await auth.verifyResponse(fragment, {challenge: CHALLENGE, origin: SITE, lookupTxt: arrays})).dnssec, false);
});

test('requests carry version 0 parameters plus v=1', async () => {
  const {lookupTxt} = setup();
  const request = await auth.newRequest({name: 'Galetaire.', callbackUrl: `${SITE}/cb`, lookupTxt});
  assert.equal(request.name, NAME);
  assert.ok(auth.CHALLENGE_RE.test(request.challenge));
  const url = new URL(request.url);
  assert.equal(url.origin, MANAGER);
  const params = Object.fromEntries(url.hash.slice('#/login?'.length).split('&').map(p => p.split(/=(.*)/s).slice(0, 2)));
  assert.equal(params.v, '1');
  assert.equal(Buffer.from(params.id, 'base64').toString(), NAME);
  assert.equal(Buffer.from(params.state, 'base64').toString(), request.challenge);
  assert.equal(Buffer.from(params.callbackUrl, 'base64').toString(), `${SITE}/cb`);
  assert.doesNotMatch(auth.requestUrl({idManagerUrl: MANAGER, name: NAME, challenge: 'x', callbackUrl: SITE, version: 0}), /v=1/);
  await assert.rejects(auth.newRequest({name: 'nobody', callbackUrl: SITE, lookupTxt}), /no _idmanager/);
});
