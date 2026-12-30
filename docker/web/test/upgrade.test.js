'use strict';

// Coming from older versions: a key without encryption (0.6.3, 0.8.0), or
// encrypted by 0.7.0.
const assert = require('assert/strict');
const fs = require('fs');
const path = require('path');
const {test, before, after} = require('node:test');
const {createClau} = require('./support/clau');
const {PASSWORD, loginHelpers} = require('./support/login');

let c;
let login, create, change, status, assertEncrypted, hash08;
before(async () => {
  c = await createClau();
  ({login, create, change, status, assertEncrypted, hash08} = loginHelpers(c));
});
after(() => c.close());

const OLD_PASSWORD = 'short one'; // 0.8.0 allowed 8 characters

test('from 0.6.3 and 0.8.0: the key is encrypted once its nsec is saved', async () => {
  // 0.6.3: a key and no password
  await c.start();
  assert.equal((await create(PASSWORD)).status, 200);
  assert.deepEqual((await status()).unprotected, {hasKey: true, weak: false});
  assert.equal(c.stored().secretKey, c.SECRET);
  assert.equal((await change(PASSWORD, PASSWORD)).status, 200);
  assert.equal((await status()).unprotected, null);
  assertEncrypted(PASSWORD);

  // 0.8.0: a password too short to encrypt with
  await c.start();
  fs.writeFileSync(c.file('login.json'), hash08(OLD_PASSWORD));
  assert.equal((await status()).needsPassword, false);
  assert.equal((await login(PASSWORD)).status, 403);
  assert.equal((await login(OLD_PASSWORD)).status, 200);
  assert.deepEqual((await status()).unprotected, {hasKey: true, weak: true});
  // The signer works meanwhile
  assert.equal((await c.pub('GET', '/api/nostr/info')).body.enabled, true);
  assert.match((await change(OLD_PASSWORD, OLD_PASSWORD)).body.error, /12 characters/);
  assert.equal(c.stored().secretKey, c.SECRET);
  assert.equal((await change(OLD_PASSWORD, PASSWORD)).status, 200);
  assertEncrypted(PASSWORD, OLD_PASSWORD);
  await c.restart();
  assert.equal((await login(OLD_PASSWORD)).status, 403);
  assert.equal((await login(PASSWORD)).status, 200);

  // 0.8.0 without a key: nothing to save
  await c.start({});
  fs.writeFileSync(c.file('login.json'), hash08(PASSWORD));
  assert.equal((await login(PASSWORD)).status, 200);
  assert.equal((await status()).unprotected, null);
  assertEncrypted(PASSWORD);

  // A damaged login.json isn't "no password"
  await c.start();
  fs.writeFileSync(c.file('login.json'), '{');
  assert.match((await create(PASSWORD)).body.error, /damaged/);
});

test('a file encrypted by 0.7.0 opens with its password, and stays encrypted', async () => {
  const old = JSON.parse(fs.readFileSync(path.join(__dirname, 'support', 'nostr-0.7.0.json'), 'utf8'));
  await c.start(old);
  assert.equal((await status()).locked, true);
  assert.equal((await login(PASSWORD)).status, 403);
  assert.deepEqual(c.stored(), old);
  assert.equal((await login('correct horse battery staple')).status, 200);
  const state = (await c.admin('GET', '/api/nostr')).body;
  assert.deepEqual([state.names, state.connections.map(x => x.name)], [['galetaire', 'belikebill'], ['My app']]);
  await c.admin('PUT', '/api/nostr', {names: ['galetaire']});
  assertEncrypted('correct horse');
  await c.restart();
  assert.equal((await login('correct horse battery staple')).status, 200);
  assert.deepEqual((await c.pub('GET', '/api/nostr/info')).body.names, ['galetaire']);
});
