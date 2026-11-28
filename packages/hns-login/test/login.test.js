'use strict';

// The package's own API (createLogin, resolverLookup) end to end, with a
// software passkey standing in for the person's device. The verifier itself is
// tested in Clau (docker/web/test), where it lives.
const assert = require('assert/strict');
const {spawn} = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {test, after} = require('node:test');
const hns = require('..');

const ID_HOST = 'id.galetaire';
const ID_MANAGER = `https://${ID_HOST}`;
const NAME = 'galetaire';
const SITE = 'https://shop.example';
const sha = data => crypto.createHash('sha256').update(data).digest();

function publish() {
  const {publicKey, privateKey} = crypto.generateKeyPairSync('ec', {namedCurve: 'P-256'});
  const spki = publicKey.export({format: 'der', type: 'spki'});
  const pem = `-----BEGIN PUBLIC KEY-----\n${spki.toString('base64')}\n-----END PUBLIC KEY-----`;
  const rawId = crypto.randomBytes(20);
  const record = hns.authRecord({fingerprint: sha(pem).toString('hex'), keyId: rawId.toString('base64'), pubKey: spki.toString('base64')});
  const zone = {[`_idmanager.${NAME}`]: [hns.idManagerRecord(ID_MANAGER)], [hns.authOwner(NAME, ID_HOST)]: [record]};
  return {privateKey, rawId, pem, zone};
}

// What an ID manager returns: params from the request URL, signed by the passkey
function sign(key, url, {site = SITE, flags = 0x05, v0 = false} = {}) {
  const params = Object.fromEntries(new URL(url).hash.split('?')[1].split('&').map(p => p.split(/=(.*)/s).slice(0, 2)));
  const challenge = Buffer.from(params.state, 'base64').toString('latin1');
  const time = Math.floor(Date.now() / 1000);
  const webauthnChallenge = v0 ? Buffer.from(challenge, 'latin1') : hns.v1Challenge({name: NAME, origin: site, challenge, time});
  const clientDataJSON = Buffer.from(JSON.stringify({type: 'webauthn.get', challenge: webauthnChallenge.toString('base64url'), origin: ID_MANAGER, crossOrigin: false}));
  const authenticatorData = Buffer.concat([sha(ID_HOST), Buffer.from([flags, 0, 0, 0, 1])]);
  const signature = crypto.sign('sha256', Buffer.concat([authenticatorData, sha(clientDataJSON)]), key.privateKey);
  if (v0) {
    const b = text => Buffer.from(text, 'latin1').toString('base64');
    return Buffer.from(JSON.stringify({
      domain: b(NAME), deviceId: b(hns.prefix(NAME, ID_HOST)), publicKey: b(key.pem), strategy: b('WebAuthnStrategy'),
      signed: signature.toString('base64'), clientDataJSON: clientDataJSON.toString('base64'), authenticatorData: authenticatorData.toString('base64'),
    }), 'latin1').toString('base64');
  }
  return `hns-login=${Buffer.from(JSON.stringify({
    v: 1, name: NAME, time, keyId: key.rawId.toString('base64url'), clientDataJSON: clientDataJSON.toString('base64url'),
    authenticatorData: authenticatorData.toString('base64url'), signature: signature.toString('base64url'),
  })).toString('base64url')}`;
}

const lookupIn = (zone, authenticated = true) => async name => ({values: zone[name] || [], authenticated});

test('a version 1 sign-in, from start() to finish()', async () => {
  const key = publish();
  const login = hns.createLogin({origin: `${SITE}/any/path`, lookupTxt: lookupIn(key.zone)});
  assert.equal(login.origin, SITE);
  const {url, state} = await login.start('Galetaire');
  assert.equal(new URL(url).origin, ID_MANAGER);
  assert.match(url, /&v=1$/);
  assert.equal(Buffer.from(new URL(url).hash.match(/callbackUrl=([^&]+)/)[1], 'base64').toString(), `${SITE}/callback`);
  assert.deepEqual({name: state.name, version: state.version, idManager: state.idManager}, {name: NAME, version: 1, idManager: ID_MANAGER});
  // The state survives a JSON session store
  const stored = JSON.parse(JSON.stringify(state));
  const result = await login.finish(`#${sign(key, url)}`, stored);
  assert.deepEqual(result, {ok: true, version: 1, name: NAME, keyId: key.rawId.toString('base64').replace(/=+$/, ''), userVerified: true, dnssec: true});
});

test('signatures for another site, or without user verification, are refused', async () => {
  const key = publish();
  const login = hns.createLogin({origin: SITE, lookupTxt: lookupIn(key.zone)});
  let {url, state} = await login.start(NAME);
  assert.match((await login.finish(sign(key, url, {site: 'https://evil.example'}), state)).reason, /another site/);
  ({url, state} = await login.start(NAME));
  assert.match((await login.finish(sign(key, url, {flags: 0x01}), state)).reason, /verify the user/);
  assert.match((await login.finish(sign(key, url), null)).reason, /no sign-in in progress/);
});

test('version 0 only when asked for', async () => {
  const key = publish();
  const strict = hns.createLogin({origin: SITE, lookupTxt: lookupIn(key.zone)});
  let {url, state} = await strict.start(NAME);
  assert.match((await strict.finish(sign(key, url, {v0: true}), state)).reason, /version 0 response/);
  // A version 0 request (as sites on the original library make)
  ({url, state} = await strict.start(NAME, {version: 0}));
  assert.doesNotMatch(url, /v=1/);
  assert.equal((await strict.finish(sign(key, url, {v0: true}), state)).version, 0);
  // Or a site that accepts either
  const lenient = hns.createLogin({origin: SITE, lookupTxt: lookupIn(key.zone), allowV0: true});
  ({url, state} = await lenient.start(NAME));
  assert.equal((await lenient.finish(sign(key, url, {v0: true}), state)).ok, true);
});

test('requireDnssec refuses records the resolver didn\'t validate', async () => {
  const key = publish();
  const login = hns.createLogin({origin: SITE, lookupTxt: lookupIn(key.zone, false), requireDnssec: true});
  const {url, state} = await login.start(NAME);
  assert.match((await login.finish(sign(key, url), state)).reason, /DNSSEC/);
});

test('options are checked', async () => {
  const lookupTxt = lookupIn({});
  assert.throws(() => hns.createLogin({lookupTxt}), /origin/);
  assert.throws(() => hns.createLogin({origin: SITE}), /resolver/);
  assert.throws(() => hns.createLogin({origin: SITE, resolver: 'not a server'}), /invalid DNS server/);
  assert.throws(() => hns.createLogin({origin: SITE, lookupTxt, callbackUrl: 'https://other.example/cb'}), /callbackUrl/);
  await assert.rejects(hns.createLogin({origin: SITE, lookupTxt}).start('nobody'), /no _idmanager/);
  await assert.rejects(hns.createLogin({origin: SITE, lookupTxt}).start('not a name'), /not a Handshake name/);
});

// resolverLookup against the stand-in resolver Clau's tests use, over real UDP
const FAKE_DNS = path.join(__dirname, '..', '..', '..', 'docker', 'web', 'test', 'support', 'fake-dns.js');
let resolver = null;
after(() => resolver && resolver.kill());

test('resolverLookup asks a resolver and reports DNSSEC validation', {skip: !fs.existsSync(FAKE_DNS)}, async () => {
  const key = publish();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hns-login-'));
  fs.writeFileSync(path.join(dir, 'records.json'), JSON.stringify(key.zone));
  const port = 20000 + Math.floor(Math.random() * 20000);
  resolver = spawn(process.execPath, [FAKE_DNS, String(port), path.join(dir, 'records.json')]);
  await new Promise(resolve => resolver.stdout.once('data', resolve));
  const lookup = hns.resolverLookup(`127.0.0.1:${port}`);
  assert.deepEqual(await lookup(`_idmanager.${NAME}`), {values: [hns.idManagerRecord(ID_MANAGER)], authenticated: true});
  const login = hns.createLogin({origin: SITE, resolver: `127.0.0.1:${port}`, requireDnssec: true});
  const {url, state} = await login.start(NAME);
  assert.equal((await login.finish(sign(key, url), state)).ok, true);
});
