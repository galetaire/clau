'use strict';

// Clau publishing into Arrel: Clau's server against a stand-in Arrel that
// records what it is sent (Arrel's own tests cover the other side).
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const {spawn} = require('child_process');
const {test} = require('node:test');
const auth = require('../lib/auth');

const CODE = `arrel1_${crypto.randomBytes(32).toString('base64url')}`;
const HOST = 'id.galetaire';

function fakeArrel() {
  const calls = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', d => (body += d));
    req.on('end', () => {
      const send = (status, data) => {
        res.writeHead(status, {'Content-Type': 'application/json'});
        res.end(JSON.stringify(data));
      };
      if (req.headers.authorization !== `Bearer ${CODE}`) return send(401, {error: 'no'});
      calls.push({method: req.method, url: req.url, body: body ? JSON.parse(body) : null});
      if (req.method === 'GET' && req.url === '/v1/zones') return send(200, {app: 'clau', zones: [{name: 'galetaire', records: []}]});
      if (req.method === 'PUT') return send(200, {status: /_auth/.test(req.url) ? 'pending' : 'live', records: []});
      if (req.method === 'POST' && /\/remove$/.test(req.url)) return send(200, {status: undefined, records: []});
      send(404, {error: 'Not found'});
    });
  });
  return {server, calls};
}

function passkeyRecord() {
  const {publicKey} = crypto.generateKeyPairSync('ec', {namedCurve: 'P-256'});
  const pem = auth.pemFromSpki(publicKey.export({format: 'der', type: 'spki'}));
  const keyId = crypto.randomBytes(16).toString('base64').replace(/=+$/, '');
  return {keyId, value: auth.authRecord({fingerprint: auth.sha256hex(pem), keyId, pubKey: pem.split('\n')[1]})};
}

test('Clau publishes its records into a paired Arrel', async t => {
  const arrel = fakeArrel();
  await new Promise(r => arrel.server.listen(0, '127.0.0.1', r));
  t.after(() => arrel.server.close());
  const admin = 13500 + Math.floor(Math.random() * 400);
  const pub = admin + 500;
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clau-arrel-'));
  const child = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: {...process.env, PORT: String(admin), CLAU_PUBLIC_PORT: String(pub), CLAU_DATA: dataDir,
      CLAU_ARREL: `127.0.0.1:${arrel.server.address().port}`, CLAU_RESOLVER: '127.0.0.1:9'},
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  child.stdout.on('data', d => (output += d));
  child.stderr.on('data', d => (output += d));
  t.after(() => child.kill());
  for (let i = 0; i < 100 && !output.includes('sign-in pages on port'); i++) await new Promise(r => setTimeout(r, 100));

  const call = async (port, method, url, body) => {
    const res = await fetch(`http://127.0.0.1:${port}${url}`, {
      method, headers: {'X-Clau': '1', ...(body ? {'Content-Type': 'application/json'} : {})}, body: body ? JSON.stringify(body) : undefined,
    });
    return {status: res.status, json: await res.json(), text: ''};
  };

  // Not paired: a new passkey isn't sent anywhere, the page shows it to copy
  await call(admin, 'PUT', '/api/settings', {hostname: HOST});
  const {value, keyId} = passkeyRecord();
  assert.deepEqual((await call(pub, 'POST', '/api/passkeys', {name: 'galetaire', value})).json, {sent: false});

  // Pairing: the code is checked, and never shown back
  assert.equal((await call(admin, 'PUT', '/api/settings', {arrelCode: 'nope'})).status, 400);
  const saved = await call(admin, 'PUT', '/api/settings', {arrelCode: CODE});
  assert.equal(saved.status, 200);
  assert.equal(saved.json.arrel.paired, true);
  assert.ok(!JSON.stringify((await call(admin, 'GET', '/api/settings')).json).includes(CODE));
  assert.deepEqual((await call(admin, 'GET', '/api/arrel')).json, {paired: true, zones: ['galetaire']});

  // _idmanager from the setup page
  const published = await call(admin, 'POST', '/api/arrel/publish', {name: 'galetaire', record: 'idmanager'});
  assert.equal(published.status, 200, JSON.stringify(published.json));
  const put = arrel.calls.find(c => c.method === 'PUT');
  assert.equal(put.url, '/v1/zones/galetaire/records/_idmanager');
  assert.deepEqual(put.body, {value: 'v=0;url=https://id.galetaire'});
  // _nostr needs the signer's key for that name
  assert.equal((await call(admin, 'POST', '/api/arrel/publish', {name: 'galetaire', record: 'nostr'})).status, 400);

  // A passkey from the public page goes to Arrel to be approved there
  const owner = auth.authOwner('galetaire', HOST).replace(/\.galetaire$/, '');
  const sent = await call(pub, 'POST', '/api/passkeys', {name: 'galetaire', value});
  assert.deepEqual(sent.json, {sent: true, status: 'pending', code: keyId.slice(0, 8)});
  const suggestion = arrel.calls.filter(c => c.method === 'PUT').pop();
  assert.equal(suggestion.url, `/v1/zones/galetaire/records/${encodeURIComponent(owner)}`);
  assert.deepEqual(suggestion.body, {value});
  // Not a valid passkey record: refused before Arrel
  const broken = value.replace(/fingerprint=[0-9a-f]{4}/, 'fingerprint=0000');
  assert.equal((await call(pub, 'POST', '/api/passkeys', {name: 'galetaire', value: broken})).status, 400);
  // A name Arrel doesn't serve: shown to copy
  assert.deepEqual((await call(pub, 'POST', '/api/passkeys', {name: 'other', value})).json, {sent: false});
  // The public port can't publish _idmanager
  assert.equal((await call(pub, 'POST', '/api/arrel/publish', {name: 'galetaire', record: 'idmanager'})).status, 405);

  // Removing a passkey from the setup page
  assert.equal((await call(admin, 'POST', '/api/arrel/remove', {name: 'galetaire', value})).status, 200);
  const removal = arrel.calls.pop();
  assert.equal(removal.url, `/v1/zones/galetaire/records/${encodeURIComponent(owner)}/remove`);

  // A refused code is reported plainly; unpairing stops sending
  await call(admin, 'PUT', '/api/settings', {arrelCode: `arrel1_${'A'.repeat(43)}`});
  const refused = await call(admin, 'POST', '/api/arrel/publish', {name: 'galetaire', record: 'idmanager'});
  assert.equal(refused.status, 502);
  assert.match(refused.json.error, /refused the pairing code/);
  await call(admin, 'PUT', '/api/settings', {arrelUnpair: true});
  assert.equal((await call(admin, 'GET', '/api/settings')).json.arrel.paired, false);
  assert.deepEqual((await call(pub, 'POST', '/api/passkeys', {name: 'galetaire', value})).json, {sent: false});
});
