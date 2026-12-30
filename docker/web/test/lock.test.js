'use strict';

// The Nostr key's lock with a passkey, against a running Clau (support/clau.js)
const assert = require('assert/strict');
const {test, before, after, beforeEach} = require('node:test');
const nostr = require('../lib/nostr');
const {createClau} = require('./support/clau');

let HOST, PORTS, ORIGIN, RESOLVER, SECRET, keys, relay, admin, pub, sign, confirm, stored, start, close;
before(async () => {
  ({HOST, PORTS, ORIGIN, RESOLVER, SECRET, keys, relay, admin, pub, sign, confirm, stored, start, close} = await createClau());
});
beforeEach(() => start());
after(() => close());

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
  assert.equal((await admin('PUT', '/api/nostr', {relays: [relay.url]})).body.isProtected, true);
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
  assert.equal((await admin('GET', '/api/nostr')).body.isProtected, false);
  const evil = (await admin('PUT', '/api/nostr', {names: ['stranger']})).body.confirm;
  const mine = (await admin('PUT', '/api/nostr', {names: ['galetaire']})).body.confirm;
  assert.equal((await confirm(mine.id, 'galetaire')).ok, true);
  assert.equal((await admin('GET', '/api/nostr')).body.isProtected, true);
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
