'use strict';

// The setup page's password (lib/login.js), against a running Clau, and the
// upgrade from 0.7.0, which could encrypt the Nostr key with a password.
const assert = require('assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {test, before, after} = require('node:test');
const nostr = require('../lib/nostr');
const {createLogin} = require('../lib/login');
const {createClau} = require('./support/clau');

const PASSWORD = 'a good password';
let c;
before(async () => {
  c = await createClau();
});
after(() => c.close());

const login = async password => {
  const res = await c.admin('POST', '/api/login', {password});
  if (res.body.session) c.use(res.body.session);
  return res;
};
const create = async password => {
  const res = await c.admin('POST', '/api/login/create', {password});
  if (res.body.session) c.use(res.body.session);
  return res;
};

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

test('choosing the password, logging in and out, and changing it', async () => {
  await c.start();
  assert.deepEqual((await c.admin('GET', '/api/login')).body, {loggedIn: false, needsPassword: true, encryptedKey: false});
  assert.match((await login(PASSWORD)).body.error, /Choose a password/);
  assert.match((await create('short')).body.error, /8 characters/);
  assert.equal((await create(PASSWORD)).status, 200);
  assert.equal((await c.admin('GET', '/api/nostr')).body.names[0], 'galetaire');
  assert.equal((await c.admin('POST', '/api/nostr/key/export')).body.nsec, nostr.nsec(c.SECRET));
  assert.doesNotMatch(fs.readFileSync(c.file('login.json'), 'utf8'), /a good password/);
  // Only the first time
  c.use('');
  assert.match((await create('someone else')).body.error, /already has a password/);

  assert.equal((await login('not the password')).status, 403);
  const first = (await login(PASSWORD)).body.session;
  const second = (await login(PASSWORD)).body.session;
  assert.notEqual(first, second);
  assert.equal((await c.admin('POST', '/api/logout')).status, 200);
  assert.equal((await c.admin('GET', '/api/settings')).status, 401);

  c.use(first);
  assert.match((await c.admin('POST', '/api/login/change', {password: 'wrong', newPassword: 'the next password'})).body.error, /Wrong/);
  const third = (await login(PASSWORD)).body.session;
  c.use(first);
  const changed = (await c.admin('POST', '/api/login/change', {password: PASSWORD, newPassword: 'the next password'})).body.session;
  for (const [token, status] of [[first, 401], [third, 401], [changed, 200]]) {
    c.use(token);
    assert.equal((await c.admin('GET', '/api/settings')).status, status);
  }
  assert.equal((await login(PASSWORD)).status, 403);

  // A restart logs out, and keeps the password; without the file, a new one
  await c.restart();
  c.use(changed);
  assert.equal((await c.admin('GET', '/api/settings')).status, 401);
  assert.equal((await login('the next password')).status, 200);
  c.use('');
  fs.writeFileSync(c.file('login.json'), '{');
  assert.match((await create(PASSWORD)).body.error, /damaged/);
  fs.rmSync(c.file('login.json'));
  assert.equal((await c.admin('GET', '/api/login')).body.needsPassword, true);
});

test('a key encrypted by 0.7.0: its password logs in, and decrypts it with its names and apps', async () => {
  const old = JSON.parse(fs.readFileSync(path.join(__dirname, 'support', 'nostr-0.7.0.json'), 'utf8'));
  await c.start(old);
  assert.deepEqual((await c.admin('GET', '/api/login')).body, {loggedIn: false, needsPassword: false, encryptedKey: true});
  // Nobody can choose another password and lose the key
  assert.match((await create(PASSWORD)).body.error, /already/);
  assert.equal((await login(PASSWORD)).status, 403);
  assert.deepEqual(c.stored(), old);

  assert.equal((await login('correct horse battery staple')).status, 200);
  const state = (await c.admin('GET', '/api/nostr')).body;
  assert.deepEqual([state.names, state.connections.map(x => x.name)], [['galetaire', 'belikebill'], ['My app']]);
  assert.equal(c.stored().secretKey, c.SECRET);
  assert.equal(c.stored().trust, undefined);
  // From now on it's the login password, and the signer works after a restart
  await c.restart();
  assert.deepEqual((await c.pub('GET', '/api/nostr/info')).body.names, ['galetaire', 'belikebill']);
  assert.equal((await login(PASSWORD)).status, 403);
  assert.equal((await login('correct horse battery staple')).status, 200);
});

test('sessions end when unused, and guessing is slowed down', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clau-login-'));
  const l = createLogin({dataDir, idle: 300, firstWait: 60000, legacy: {waiting: () => false}});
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
