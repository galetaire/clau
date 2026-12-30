'use strict';

// The Nostr key encrypted with a password, against a running Clau
// (support/clau.js), including what someone who reaches its files can try.
const assert = require('assert/strict');
const fs = require('fs');
const {test, before, after} = require('node:test');
const nostr = require('../lib/nostr');
const vault = require('../lib/vault');
const {createConfirmations} = require('../lib/confirm');
const {createClau} = require('./support/clau');

const PASSWORD = 'correct horse battery staple';
let c;
before(async () => {
  c = await createClau();
});
after(() => c.close());

const ask = async (method, route, body) => (await c.admin(method, route, body)).body.confirm;
const withPassword = async (id, password = PASSWORD) => (await c.pub('POST', '/api/confirm', {id, password})).body;
const unlock = async password => withPassword((await ask('POST', '/api/nostr/unlock')).id, password);
const state = async () => (await c.admin('GET', '/api/nostr')).body;

// A key named galetaire, encrypted with PASSWORD
async function encrypted() {
  await c.start();
  const {id} = await ask('POST', '/api/nostr/password');
  assert.deepEqual(await c.confirm(id, 'galetaire', {}, {newPassword: PASSWORD}), {ok: true});
}

test('the file: nothing readable, and any change is noticed', async () => {
  const lock = await vault.createLock(PASSWORD);
  const value = {secretKey: c.SECRET, names: ['galetaire']};
  const sealed = vault.seal(value, lock);
  assert.doesNotMatch(JSON.stringify(sealed), /67dea2ed|galetaire/);
  assert.deepEqual((await vault.open(sealed, PASSWORD)).value, value);
  assert.equal(await vault.open(sealed, `${PASSWORD}!`), null);
  const flipped = Buffer.from(sealed.data, 'base64');
  flipped[0] ^= 1;
  assert.equal(await vault.open({...sealed, data: flipped.toString('base64')}, PASSWORD), null);
  // Not reused between saves
  assert.notEqual(vault.seal(value, lock).iv, sealed.iv);
  // Costs that would exhaust the memory, or make guessing cheap to hide
  await assert.rejects(vault.open({...sealed, kdf: {...sealed.kdf, N: 2 ** 30}}, PASSWORD), /damaged/);
  await assert.rejects(vault.createLock('short'), /12 characters/);
  await assert.rejects(vault.createLock('aaaaaaaaaaaaaaa'), /too easy/);
});

test('setting the first password takes the passkey, and encrypts the file at once', async () => {
  await c.start();
  const {id, here} = await ask('POST', '/api/nostr/password');
  assert.equal(here, false);
  const view = (await c.pub('GET', `/api/confirm?id=${id}`)).body;
  assert.deepEqual([view.proofs, view.newPassword], [['passkey'], true]);
  // Without proof, with someone else's, or a poor password
  assert.equal((await c.pub('POST', '/api/confirm', {id, newPassword: PASSWORD})).body.ok, false);
  assert.equal((await c.confirm(id, 'stranger', {}, {newPassword: PASSWORD})).ok, false);
  assert.match((await c.confirm(id, 'galetaire', {}, {newPassword: 'short'})).reason, /12 characters/);
  assert.equal(c.stored().secretKey, c.SECRET);

  assert.equal((await c.confirm(id, 'galetaire', {}, {newPassword: PASSWORD})).ok, true);
  assert.deepEqual(Object.keys(c.stored()), ['npub', 'sealed']);
  assert.doesNotMatch(fs.readFileSync(c.file('nostr.json'), 'utf8'), new RegExp(`${c.SECRET}|galetaire`));
  const now = await state();
  assert.deepEqual([now.encrypted, now.sealed, now.names], [true, false, ['galetaire']]);
});

test('after a restart: locked, and only the password opens it', async () => {
  await encrypted();
  const before = fs.readFileSync(c.file('nostr.json'), 'utf8');
  await c.restart();
  const locked = await state();
  assert.deepEqual([locked.hasKey, locked.sealed, locked.isProtected, locked.names, locked.pubkey], [true, true, true, [], '']);
  assert.match(locked.npub, /^npub1/);
  assert.equal((await c.pub('GET', '/api/nostr/info')).body.enabled, false);
  for (const [method, route, body] of [
    ['POST', '/api/nostr/key/export'], ['POST', '/api/nostr/key/remove'], ['POST', '/api/nostr/key', {generate: true}],
    ['PUT', '/api/nostr', {names: ['stranger']}], ['PUT', '/api/nostr', {relays: [c.relay.url]}], ['POST', '/api/nostr/password'],
    ['POST', '/api/nostr/connections/remove', {pubkey: 'x'}], ['PUT', '/api/settings', {resolver: '127.0.0.1:9'}],
  ]) {
    const res = await c.admin(method, route, body);
    assert.match(String(res.body.error), /locked/, `${method} ${route}`);
  }
  assert.match((await c.pub('POST', '/api/nostr/approvals', {type: 'link'})).body.error, /locked/);
  assert.equal(fs.readFileSync(c.file('nostr.json'), 'utf8'), before);

  // Not the passkey, not another password, not without starting from the setup page
  const {id} = await ask('POST', '/api/nostr/unlock');
  assert.equal((await c.confirm(id, 'galetaire')).ok, false);
  assert.deepEqual(await withPassword(id, 'wrong password'), {ok: false, reason: 'Wrong password.'});
  assert.match((await withPassword('0'.repeat(32))).error, /expired/);
  assert.equal((await state()).sealed, true);
  assert.equal((await withPassword(id)).ok, true);
  assert.deepEqual([(await state()).sealed, (await state()).names], [false, ['galetaire']]);
  // The passkey works again
  const show = await ask('POST', '/api/nostr/key/export');
  assert.equal((await c.confirm(show.id, 'galetaire')).nsec, nostr.nsec(c.SECRET));
});

test('the password stands in for a passkey, also from the setup page, but never shows the nsec there', async () => {
  await encrypted();
  const show = await ask('POST', '/api/nostr/key/export');
  assert.equal(show.here, false);
  const here = await c.admin('POST', '/api/confirm', {id: show.id, password: PASSWORD});
  assert.match(here.body.error, /sign-in page/);
  assert.doesNotMatch(JSON.stringify(here.body), /nsec1/);
  assert.equal((await withPassword(show.id)).nsec, nostr.nsec(c.SECRET));

  // A broken sign-in page: change the address with the password alone
  const move = await ask('PUT', '/api/settings', {hostname: 'id.belikebill', resolver: c.RESOLVER});
  assert.equal(move.here, true);
  assert.deepEqual((await c.admin('POST', '/api/confirm', {id: move.id, password: 'wrong password'})).body, {ok: false, reason: 'Wrong password.'});
  // The setup page takes only the password: no passkey, no empty answer
  assert.equal((await c.admin('POST', '/api/confirm', {id: move.id, response: 'x'})).body.ok, false);
  assert.deepEqual((await c.admin('POST', '/api/confirm', {id: move.id, password: PASSWORD})).body, {ok: true});
  assert.equal((await c.admin('GET', '/api/settings')).body.hostname, 'id.belikebill');
  // And unlock from there too
  await c.restart();
  const open = await ask('POST', '/api/nostr/unlock');
  assert.equal((await c.admin('POST', '/api/confirm', {id: open.id, password: PASSWORD})).body.ok, true);
});

test('changing the password: the old one stops working', async () => {
  await encrypted();
  const {id} = await ask('POST', '/api/nostr/password');
  const next = 'another long password';
  assert.equal((await c.pub('POST', '/api/confirm', {id, newPassword: next})).body.ok, false);
  assert.equal((await c.pub('POST', '/api/confirm', {id, password: PASSWORD, newPassword: next})).body.ok, true);
  await c.restart();
  assert.equal((await unlock(PASSWORD)).ok, false);
  assert.equal((await unlock(next)).ok, true);
});

test('an encrypted key without names: a first name takes the password, not its own passkey', async () => {
  await c.start({names: []});
  const {id} = await ask('POST', '/api/nostr/password');
  assert.deepEqual((await c.pub('GET', `/api/confirm?id=${id}`)).body.proofs, ['none']);
  // Two requests started while nothing protected the key
  const stale = await ask('POST', '/api/nostr/password');
  const evil = await ask('PUT', '/api/nostr', {names: ['stranger']});
  assert.equal((await c.pub('POST', '/api/confirm', {id, newPassword: PASSWORD})).body.ok, true);
  assert.equal((await c.pub('POST', '/api/confirm', {id: stale.id, newPassword: 'the attacker password'})).body.ok, false);
  assert.equal((await c.confirm(evil.id, 'stranger')).ok, false);
  const add = await ask('PUT', '/api/nostr', {names: ['galetaire']});
  assert.equal((await c.confirm(add.id, 'galetaire')).ok, false);
  assert.equal((await withPassword(add.id)).ok, true);
  assert.deepEqual((await state()).names, ['galetaire']);
});

test('someone who edits Clau\'s files gets nowhere', async () => {
  await encrypted();
  // Another address and resolver, while Clau runs unlocked
  const settings = JSON.parse(fs.readFileSync(c.file('settings.json'), 'utf8'));
  fs.writeFileSync(c.file('settings.json'), JSON.stringify({...settings, hostname: 'id.evil', resolver: '127.0.0.1:9'}));
  const view = (await c.admin('GET', '/api/settings')).body;
  assert.deepEqual(view.confirmed, {hostname: c.HOST, resolver: c.RESOLVER});
  const show = await ask('POST', '/api/nostr/key/export');
  assert.ok(show.url.startsWith(`${c.ORIGIN}/`));
  // Saving what the edited file says is a change to confirm
  assert.ok((await c.admin('PUT', '/api/settings', {hostname: 'id.evil', resolver: c.RESOLVER})).body.confirm);
  // Putting the confirmed values back isn't
  assert.equal((await c.admin('PUT', '/api/settings', {hostname: c.HOST, resolver: c.RESOLVER})).body.confirmed, null);

  // An "unlock" file does nothing any more
  fs.writeFileSync(c.file('unlock'), '');
  assert.ok((await c.admin('POST', '/api/nostr/key/export')).body.confirm);

  // Names or apps written into the encrypted file are ignored
  await c.stop();
  fs.writeFileSync(c.file('nostr.json'), JSON.stringify({...c.stored(), names: ['stranger'], connections: {['a'.repeat(64)]: {name: 'evil'}}}));
  await c.restart();
  assert.equal((await unlock(PASSWORD)).ok, true);
  assert.deepEqual([(await state()).names, (await state()).connections], [['galetaire'], []]);
});

test('removing an encrypted key leaves nothing locked', async () => {
  await encrypted();
  const {id} = await ask('POST', '/api/nostr/key/remove');
  assert.equal((await withPassword(id)).ok, true);
  const now = await state();
  assert.deepEqual([now.hasKey, now.encrypted, now.isProtected, now.names], [false, false, false, []]);
  await c.restart();
  assert.equal((await state()).sealed, false);
});

test('guessing is slowed down, one password at a time', async () => {
  const confirmations = createConfirmations({verifyPasskey: async () => ({ok: false}), firstWait: 60000});
  const make = () => confirmations.create({
    title: '', text: [], button: '', proofs: () => ['password'], signers: () => [], run: () => {},
    checkPassword: async password => {
      await new Promise(resolve => setTimeout(resolve, 20));
      return password === PASSWORD;
    },
  });
  const id = make();
  const two = await Promise.allSettled([confirmations.confirm(id, {password: 'a'}), confirmations.confirm(id, {password: 'b'})]);
  assert.equal(two.filter(r => r.status === 'rejected' && /another password/.test(r.reason.message)).length, 1);
  for (let i = 0; i < 4; i++) assert.equal((await confirmations.confirm(id, {password: 'wrong'})).ok, false);
  // Now even the right one waits, also with a new request
  await assert.rejects(confirmations.confirm(id, {password: PASSWORD}), /Too many wrong passwords/);
  await assert.rejects(confirmations.confirm(make(), {password: PASSWORD}), /Too many wrong passwords/);
});
