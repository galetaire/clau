'use strict';

// Logging in to a running Clau (support/clau.js), and what its files may tell.
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const nostr = require('../../lib/nostr');

const PASSWORD = 'a good password';

function loginHelpers(c) {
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
  // login.json as 0.8.0 wrote it
  const hash08 = password => {
    const salt = crypto.randomBytes(16);
    const kdf = {N: 2 ** 16, r: 8, p: 1};
    const hash = crypto.scryptSync(password, salt, 32, {...kdf, maxmem: 256 * 1024 * 1024});
    return JSON.stringify({kdf, salt: salt.toString('base64'), hash: hash.toString('base64')});
  };
  const change = async (password, newPassword) => {
    const res = await c.admin('POST', '/api/login/change', {password, newPassword});
    if (res.body.session) c.use(res.body.session);
    return res;
  };
  const status = async () => (await c.admin('GET', '/api/login')).body;
  // Nothing in the data folder tells the key, the names, the apps or the password
  const assertEncrypted = (...passwords) => {
    assert.deepEqual(Object.keys(c.stored()), ['sealed']);
    assert.equal(fs.existsSync(c.file('login.json')), false);
    const dir = path.dirname(c.file('nostr.json'));
    const all = fs.readdirSync(dir).filter(f => f !== 'settings.json').map(f => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');
    for (const text of [c.SECRET, nostr.nsec(c.SECRET), 'galetaire', ...passwords]) assert.ok(!all.includes(text), text);
  };
  return {login, create, change, status, assertEncrypted, hash08};
}

module.exports = {PASSWORD, loginHelpers};
