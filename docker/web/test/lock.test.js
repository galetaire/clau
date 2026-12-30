'use strict';

// The Nostr key's lock, against a running Clau (server.js) with real passkey
// checks: a stand-in resolver holds the records, and software passkeys sign as
// Clau's confirmation page does.
const assert = require('assert/strict');
const {spawn} = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {test, before, after, beforeEach} = require('node:test');
const auth = require('../lib/auth');
const nostr = require('../lib/nostr');
const {startRelay} = require('./support/fake-relay');

const HOST = 'id.localhost';
const sha = data => crypto.createHash('sha256').update(data).digest();
const port = () => 20000 + Math.floor(Math.random() * 20000);
const PORTS = {admin: port(), pub: port(), dns: port()};
const ORIGIN = `http://${HOST}:${PORTS.pub}`;
const RESOLVER = `127.0.0.1:${PORTS.dns}`;
const SECRET = '67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa';
const keys = {};
let dir;
let relay;
let dns;
let clau;

async function call(which, method, route, body) {
  const res = await fetch(`http://127.0.0.1:${PORTS[which]}${route}`, {
    method, headers: {'Content-Type': 'application/json', 'X-Clau': '1'}, body: body && JSON.stringify(body),
  });
  return {status: res.status, body: await res.json()};
}
const admin = (...args) => call('admin', ...args);
const pub = (...args) => call('pub', ...args);

// What the confirmation page sends after the passkey signs
function sign(challenge, name, {origin = ORIGIN, key = keys[name]} = {}) {
  const time = Math.floor(Date.now() / 1000);
  const clientDataJSON = Buffer.from(JSON.stringify({type: 'webauthn.get', challenge: auth.v1Challenge({name, origin, challenge, time}).toString('base64url'), origin: ORIGIN, crossOrigin: false}));
  const authenticatorData = Buffer.concat([sha(HOST), Buffer.from([5, 0, 0, 0, 1])]);
  const signature = crypto.sign('sha256', Buffer.concat([authenticatorData, sha(clientDataJSON)]), key.privateKey);
  return `hns-login=${Buffer.from(JSON.stringify({v: 1, name, time, keyId: key.rawId.toString('base64url'), clientDataJSON: clientDataJSON.toString('base64url'),
    authenticatorData: authenticatorData.toString('base64url'), signature: signature.toString('base64url')})).toString('base64url')}`;
}
async function confirm(id, name, options) {
  const {body} = await pub('GET', `/api/confirm?id=${id}`);
  return (await pub('POST', '/api/confirm', {id, response: sign(body.challenge || '0'.repeat(48), name, options)})).body;
}
const stored = () => JSON.parse(fs.readFileSync(path.join(dir, 'nostr.json'), 'utf8'));
const unlockFile = () => path.join(dir, 'unlock');

async function start({names = ['galetaire'], secretKey = SECRET, hostname = HOST} = {}) {
  if (clau) {
    const gone = new Promise(resolve => clau.once('exit', resolve));
    clau.kill();
    await gone;
  }
  fs.rmSync(unlockFile(), {force: true});
  fs.writeFileSync(path.join(dir, 'settings.json'), JSON.stringify({hostname, resolver: RESOLVER, names: []}));
  fs.writeFileSync(path.join(dir, 'nostr.json'), JSON.stringify({secretKey, names, relays: [relay.url], connections: {}}));
  clau = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: {...process.env, PORT: PORTS.admin, CLAU_PUBLIC_PORT: PORTS.pub, CLAU_HOST_PORT: PORTS.pub, CLAU_DATA: dir}, stdio: ['ignore', 'pipe', 'inherit'],
  });
  await new Promise(resolve => {
    let out = '';
    clau.stdout.on('data', data => {
      out += data;
      if (/setup on port/.test(out) && /sign-in pages on port/.test(out)) resolve();
    });
  });
}

before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clau-lock-'));
  relay = await startRelay();
  const records = {};
  for (const name of ['galetaire', 'belikebill', 'stranger']) {
    const {publicKey, privateKey} = crypto.generateKeyPairSync('ec', {namedCurve: 'P-256'});
    const pem = auth.pemFromSpki(publicKey.export({format: 'der', type: 'spki'}));
    const rawId = crypto.randomBytes(20);
    keys[name] = {privateKey, rawId};
    records[`_idmanager.${name}`] = [auth.idManagerRecord(ORIGIN)];
    records[auth.authOwner(name, HOST)] = [auth.authRecord({fingerprint: auth.sha256hex(pem), keyId: rawId.toString('base64'), pubKey: pem.split('\n')[1]})];
  }
  fs.writeFileSync(path.join(dir, 'records.json'), JSON.stringify(records));
  dns = spawn(process.execPath, [path.join(__dirname, 'support', 'fake-dns.js'), String(PORTS.dns), path.join(dir, 'records.json')]);
  await new Promise(resolve => dns.stdout.once('data', resolve));
});
beforeEach(() => start());
after(async () => {
  clau.kill();
  dns.kill();
  await relay.close();
});

test('the setup page alone gets nothing: each sensitive action waits for a passkey', async () => {
  const actions = [
    ['POST', '/api/nostr/key/export'],
    ['POST', '/api/nostr/key/remove'],
    ['POST', '/api/nostr/key', {generate: true}],
    ['POST', '/api/nostr/key', {nsec: nostr.nsec('11'.repeat(32))}],
    ['PUT', '/api/nostr', {names: ['galetaire', 'stranger']}],
    ['PUT', '/api/nostr', {names: ['stranger']}],
    ['PUT', '/api/nostr', {name: 'stranger'}],
    ['PUT', '/api/settings', {hostname: 'id.stranger'}],
    ['PUT', '/api/settings', {hostname: ''}],
    ['PUT', '/api/settings', {resolver: `localhost:${PORTS.dns}`}],
  ];
  for (const [method, route, body] of actions) {
    const label = `${method} ${route} ${JSON.stringify(body)}`;
    const res = await admin(method, route, body);
    assert.equal(res.status, 200, `${label}: ${JSON.stringify(res.body)}`);
    assert.deepEqual(Object.keys(res.body), ['confirm'], label);
    assert.ok(res.body.confirm.url.startsWith(`${ORIGIN}/#/confirm?id=`));
    assert.doesNotMatch(JSON.stringify(res.body), /nsec1/, label);
  }
  // Emptying the list would take the lock off
  assert.match((await admin('PUT', '/api/nostr', {names: []})).body.error, /at least one name/);
  assert.equal(stored().secretKey, SECRET);
  assert.deepEqual(stored().names, ['galetaire']);
  assert.equal((await admin('GET', '/api/settings')).body.hostname, HOST);
  assert.equal((await admin('GET', '/api/settings')).body.resolver, RESOLVER);
});

test('everyday actions stay free', async () => {
  assert.equal((await admin('PUT', '/api/nostr', {relays: [relay.url]})).body.locked, true);
  assert.deepEqual((await admin('POST', '/api/names', {name: 'belikebill'})).body.names, ['belikebill']);
  // Saving the settings unchanged
  assert.equal((await admin('PUT', '/api/settings', {hostname: HOST, resolver: RESOLVER})).body.hostname, HOST);
});

test('the nsec: shown to the confirming page only, once, and only for the key\'s names', async () => {
  const {confirm: c} = (await admin('POST', '/api/nostr/key/export')).body;
  const view = (await pub('GET', `/api/confirm?id=${c.id}`)).body;
  assert.deepEqual(view.names, ['galetaire']);
  assert.match(view.title, /secret key/);
  assert.match((await confirm(c.id, 'stranger')).reason, /isn't one of/);
  // A signature made for another site, with the right passkey
  assert.equal((await confirm(c.id, 'galetaire', {origin: 'https://evil.example'})).ok, false);
  // Another passkey claiming to be galetaire's
  assert.equal((await confirm(c.id, 'galetaire', {key: keys.stranger})).ok, false);
  assert.equal((await admin('GET', `/api/confirm?id=${c.id}`)).body.state, 'pending');

  const response = sign(view.challenge, 'galetaire');
  const both = await Promise.all([pub('POST', '/api/confirm', {id: c.id, response}), pub('POST', '/api/confirm', {id: c.id, response})]);
  assert.equal(both.filter(r => r.body.nsec === nostr.nsec(SECRET)).length, 1);
  assert.match((await pub('POST', '/api/confirm', {id: c.id, response})).body.error, /expired/);
  assert.deepEqual((await admin('GET', `/api/confirm?id=${c.id}`)).body, {state: 'done'});
});

test('names: added and removed with a passkey of the current ones', async () => {
  const add = (await admin('PUT', '/api/nostr', {names: ['galetaire', 'belikebill']})).body.confirm;
  // The new name can't let itself in
  assert.equal((await confirm(add.id, 'belikebill')).ok, false);
  assert.equal((await confirm(add.id, 'galetaire')).ok, true);
  assert.deepEqual(stored().names, ['galetaire', 'belikebill']);
  const remove = (await admin('PUT', '/api/nostr', {names: ['belikebill']})).body.confirm;
  // Waiting since galetaire was a name of the key: no use once it isn't
  const late = (await admin('POST', '/api/nostr/key/export')).body.confirm;
  assert.equal((await confirm(remove.id, 'galetaire')).ok, true);
  assert.deepEqual(stored().names, ['belikebill']);
  assert.equal((await confirm(late.id, 'galetaire')).ok, false);
});

test('two removals waiting together can\'t empty the list', async () => {
  await start({names: ['galetaire', 'belikebill']});
  const a = (await admin('PUT', '/api/nostr', {names: ['galetaire']})).body.confirm;
  const b = (await admin('PUT', '/api/nostr', {names: ['belikebill']})).body.confirm;
  assert.equal((await confirm(a.id, 'galetaire')).ok, true);
  assert.match((await confirm(b.id, 'galetaire')).error, /at least one name/);
  assert.deepEqual(stored().names, ['galetaire']);
  assert.equal((await admin('GET', `/api/confirm?id=${b.id}`)).body.state, 'failed');
});

test('the first name proves its passkey, and a request made before it gets no shortcut', async () => {
  await start({names: []});
  assert.equal((await admin('GET', '/api/nostr')).body.locked, false);
  const evil = (await admin('PUT', '/api/nostr', {names: ['stranger']})).body.confirm;
  const mine = (await admin('PUT', '/api/nostr', {names: ['galetaire']})).body.confirm;
  assert.equal((await confirm(mine.id, 'galetaire')).ok, true);
  assert.equal((await admin('GET', '/api/nostr')).body.locked, true);
  assert.equal((await confirm(evil.id, 'stranger')).ok, false);
  assert.deepEqual(stored().names, ['galetaire']);
});

test('names left before there is a key don\'t come with the first key', async () => {
  await start({names: [], secretKey: ''});
  await admin('PUT', '/api/nostr', {names: ['stranger']});
  const state = (await admin('POST', '/api/nostr/key', {nsec: nostr.nsec(SECRET)})).body;
  assert.deepEqual([state.hasKey, state.names], [true, []]);
});

test('replacing and removing the key, and changing the settings, once confirmed', async () => {
  const other = '11'.repeat(32);
  const replace = (await admin('POST', '/api/nostr/key', {nsec: nostr.nsec(other)})).body.confirm;
  const view = (await pub('GET', `/api/confirm?id=${replace.id}`)).body;
  assert.ok(view.text.join(' ').includes(nostr.npub(nostr.publicKey(Buffer.from(other, 'hex')).toString('hex'))));
  assert.doesNotMatch(JSON.stringify(view), /nsec1/);
  assert.equal((await confirm(replace.id, 'galetaire')).ok, true);
  assert.equal(stored().secretKey, other);
  assert.match((await admin('POST', '/api/nostr/key', {nsec: 'nsec1nonsense'})).body.error, /Enter your nsec/);

  const resolver = (await admin('PUT', '/api/settings', {resolver: `localhost:${PORTS.dns}`})).body.confirm;
  assert.equal((await confirm(resolver.id, 'galetaire')).ok, true);
  assert.equal((await admin('GET', '/api/settings')).body.resolver, `localhost:${PORTS.dns}`);

  const remove = (await admin('POST', '/api/nostr/key/remove')).body.confirm;
  assert.equal((await confirm(remove.id, 'galetaire')).ok, true);
  assert.deepEqual([stored().secretKey, stored().names], ['', []]);
});

test('a resolver that doesn\'t answer is refused before it can lock you out', async () => {
  const res = await admin('PUT', '/api/settings', {resolver: '127.0.0.1:9'});
  assert.equal(res.status, 400);
  assert.match(res.body.error, /doesn't answer/);
});

test('cancelled requests can\'t be confirmed', async () => {
  const {id} = (await admin('POST', '/api/nostr/key/export')).body.confirm;
  const {challenge} = (await pub('GET', `/api/confirm?id=${id}`)).body;
  await pub('POST', '/api/confirm/deny', {id});
  assert.equal((await admin('GET', `/api/confirm?id=${id}`)).body.state, 'denied');
  assert.match((await pub('POST', '/api/confirm', {id, response: sign(challenge, 'galetaire')})).body.error, /expired/);
});

test('the public port can\'t start any of this', async () => {
  for (const route of ['/api/nostr/key/export', '/api/nostr/key', '/api/nostr/key/remove']) assert.equal((await pub('POST', route, {})).status, 405);
  assert.equal((await pub('PUT', '/api/settings', {})).status, 405);
});

test('recovery: a fresh unlock file stands in for the passkey, an old one doesn\'t', async () => {
  fs.writeFileSync(unlockFile(), '');
  const state = (await admin('GET', '/api/nostr')).body;
  assert.deepEqual([state.locked, state.unlocked], [false, true]);
  assert.equal((await admin('POST', '/api/nostr/key/export')).body.nsec, nostr.nsec(SECRET));
  const old = Date.now() / 1000 - 16 * 60;
  fs.utimesSync(unlockFile(), old, old);
  assert.ok((await admin('POST', '/api/nostr/key/export')).body.confirm);
  // Nor one dated in the future
  fs.utimesSync(unlockFile(), old + 86400, old + 86400);
  assert.ok((await admin('POST', '/api/nostr/key/export')).body.confirm);
});
