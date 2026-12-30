'use strict';

// What the password protects: a locked key after a restart, tampered files, and
// guessing.
const assert = require('assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {test, before, after} = require('node:test');
const {createLogin} = require('../lib/login');
const {createSigner} = require('../lib/signer');
const {createClau} = require('./support/clau');
const {PASSWORD, loginHelpers} = require('./support/login');

let c;
let login, create, change, status, assertEncrypted, hash08;
before(async () => {
  c = await createClau();
  ({login, create, change, status, assertEncrypted, hash08} = loginHelpers(c));
});
after(() => c.close());

test('while locked, nothing signs, and no file in the data folder gets around the password', async () => {
  await c.start();
  await create(PASSWORD);
  await change(PASSWORD, PASSWORD);
  const file = fs.readFileSync(c.file('nostr.json'), 'utf8');
  await c.restart();
  c.use('');
  assert.deepEqual(await status(), {loggedIn: false, needsPassword: false, locked: true, unprotected: null});
  assert.deepEqual((await c.pub('GET', '/api/nostr/info')).body, {enabled: false, locked: true, names: [], name: '', npub: ''});
  assert.match((await c.pub('POST', '/api/nostr/approvals', {type: 'link'})).body.error, /locked/);
  await new Promise(resolve => setTimeout(resolve, 200));
  assert.equal(c.relay.clients.size, 0);
  // Someone else's login.json, or none
  fs.writeFileSync(c.file('login.json'), hash08('someone else’s'));
  await c.restart();
  assert.equal((await login('someone else’s')).status, 403);
  assert.match((await create('someone else’s')).body.error, /already/);
  assert.equal(fs.readFileSync(c.file('nostr.json'), 'utf8'), file);
  assert.equal((await login(PASSWORD)).status, 200);
  assertEncrypted(PASSWORD);
  assert.equal((await c.pub('GET', '/api/nostr/info')).body.enabled, true);

  // A changed or damaged file is refused, never written over
  const changed = JSON.parse(file);
  changed.sealed.data = `A${changed.sealed.data.slice(1)}` === changed.sealed.data ? `B${changed.sealed.data.slice(1)}` : `A${changed.sealed.data.slice(1)}`;
  for (const [text, error] of [[JSON.stringify(changed), /Wrong password/], ['{"sealed":{"v":1}}', /damaged/], ['', /damaged/]]) {
    fs.writeFileSync(c.file('nostr.json'), text);
    await c.restart();
    assert.match((await login(PASSWORD)).body.error, error);
    assert.ok((await create(PASSWORD)).status >= 400);
    assert.equal(fs.readFileSync(c.file('nostr.json'), 'utf8'), text);
  }
});

test('sessions end when unused, and guessing is slowed down', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clau-login-'));
  const signer = createSigner({dataDir, origin: () => '', verifyPasskey: async () => ({ok: false})});
  const l = createLogin({dataDir, signer, idle: 300, firstWait: 60000});
  const token = await l.create(PASSWORD);
  for (let i = 0; i < 3; i++) {
    await new Promise(resolve => setTimeout(resolve, 150));
    assert.equal(l.isOpen(token), true);
  }
  await new Promise(resolve => setTimeout(resolve, 400));
  assert.equal(l.isOpen(token), false);

  const two = await Promise.allSettled([l.login('a'), l.login('b')]);
  assert.equal(two.filter(r => /another password/.test(r.reason.message)).length, 1);
  for (let i = 0; i < 4; i++) await assert.rejects(l.login('wrong'), /Wrong password/);
  await assert.rejects(l.login(PASSWORD), /Too many wrong passwords/);
  await assert.rejects(l.change(PASSWORD, 'the next password'), /Too many wrong passwords/);
  fs.rmSync(dataDir, {recursive: true, force: true});
});
