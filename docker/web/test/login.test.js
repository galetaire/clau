'use strict';

// The setup page's password (lib/login.js), which also encrypts the Nostr key,
// against a running Clau. See also lock.test.js and upgrade.test.js.
const assert = require('assert/strict');
const fs = require('fs');
const path = require('path');
const {test, before, after} = require('node:test');
const nostr = require('../lib/nostr');
const {createClau} = require('./support/clau');
const {PASSWORD, loginHelpers} = require('./support/login');

let c;
let login, create, change, status, assertEncrypted;
before(async () => {
  c = await createClau();
  ({login, create, change, status, assertEncrypted} = loginHelpers(c));
});
after(() => c.close());

test('without logging in, the setup page\'s API gives and does nothing', async () => {
  await c.start();
  const before = fs.readFileSync(c.file('nostr.json'), 'utf8');
  const routes = [...fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8').split('const adminRoutes')[1].split('const publicRoutes')[0]
    .matchAll(/'(GET|POST|PUT) (\/api\/[\w/]+)'/g)].map(m => [m[1], m[2]]);
  assert.ok(routes.length >= 14, String(routes.length));
  for (const token of ['', 'x', '0'.repeat(64)]) {
    c.use(token);
    for (const [method, route] of routes) {
      const res = await c.admin(method, route, method === 'GET' ? undefined : {});
      assert.deepEqual([res.status, res.body], [401, {error: 'Log in to Clau.'}], `${method} ${route}`);
    }
  }
  assert.equal(fs.readFileSync(c.file('nostr.json'), 'utf8'), before);
  // The sign-in pages need no password, and don't offer the login
  assert.equal((await c.pub('GET', '/api/info')).status, 200);
  assert.equal((await c.pub('POST', '/api/login', {password: PASSWORD})).status, 405);
  assert.equal((await c.pub('POST', '/api/login/create', {password: PASSWORD})).status, 405);
});

test('a new install: the password encrypts from the start, and changing it re-encrypts', async () => {
  await c.start({});
  fs.rmSync(c.file('nostr.json'));
  await c.restart();
  assert.deepEqual(await status(), {loggedIn: false, needsPassword: true, locked: false, unprotected: null});
  assert.match((await login(PASSWORD)).body.error, /Choose a password/);
  assert.match((await create('elevenchars')).body.error, /12 characters/);
  assert.match((await create('aaaaaaaaaaaaaaaa')).body.error, /too easy/);
  assert.equal((await create(PASSWORD)).status, 200);
  assert.deepEqual(await status(), {loggedIn: true, needsPassword: false, locked: false, unprotected: null});
  await c.admin('POST', '/api/nostr/key', {nsec: nostr.nsec(c.SECRET)});
  await c.admin('PUT', '/api/nostr', {names: ['galetaire']});
  assert.equal((await c.admin('POST', '/api/nostr/key/export')).body.nsec, nostr.nsec(c.SECRET));
  assertEncrypted(PASSWORD);
  // Only the first time
  c.use('');
  assert.match((await create('someone else’s')).body.error, /already has a password/);

  assert.equal((await login('not the password')).status, 403);
  const first = (await login(PASSWORD)).body.session;
  const second = (await login(PASSWORD)).body.session;
  assert.notEqual(first, second);
  assert.equal((await c.admin('POST', '/api/logout')).status, 200);
  assert.equal((await c.admin('GET', '/api/settings')).status, 401);
  // Logging out doesn't lock the signer
  assert.equal((await c.pub('GET', '/api/nostr/info')).body.enabled, true);

  c.use(first);
  assert.match((await change('wrong', 'the next password')).body.error, /Wrong/);
  const third = (await login(PASSWORD)).body.session;
  c.use(first);
  const changed = (await change(PASSWORD, 'the next password')).body.session;
  for (const [token, code] of [[first, 401], [third, 401], [changed, 200]]) {
    c.use(token);
    assert.equal((await c.admin('GET', '/api/settings')).status, code);
  }
  assertEncrypted(PASSWORD, 'the next password');
  assert.equal((await login(PASSWORD)).status, 403);

  // A restart logs out and locks; only the new password unlocks
  await c.restart();
  c.use(changed);
  assert.equal((await c.admin('GET', '/api/settings')).status, 401);
  assert.equal((await login(PASSWORD)).status, 403);
  assert.equal((await login('the next password')).status, 200);
  assert.equal((await c.admin('POST', '/api/nostr/key/export')).body.nsec, nostr.nsec(c.SECRET));
});
