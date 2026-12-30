'use strict';

// A running Clau (server.js) for tests, with real passkey checks: a stand-in
// resolver holds the records, and software passkeys sign as Clau's confirmation
// page does. galetaire, belikebill and stranger each have a passkey.
const {spawn} = require('child_process');
const crypto = require('crypto');
const dgram = require('dgram');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const auth = require('../../lib/auth');
const {startRelay} = require('./fake-relay');

const HOST = 'id.localhost';
const SECRET = '67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa';
const sha = data => crypto.createHash('sha256').update(data).digest();

// Free ports from the system (random ones can fall in ranges Windows reserves),
// held together so they differ
async function freePorts() {
  const servers = [net.createServer(), net.createServer()];
  await Promise.all(servers.map(s => new Promise((resolve, reject) => s.once('error', reject).listen(0, resolve))));
  const udp = dgram.createSocket('udp4');
  await new Promise((resolve, reject) => udp.once('error', reject).bind(0, '127.0.0.1', resolve));
  const [admin, pub, dns] = [...servers, udp].map(s => s.address().port);
  await Promise.all([...servers, udp].map(s => new Promise(resolve => s.close(resolve))));
  return {admin, pub, dns};
}

async function createClau() {
  const PORTS = await freePorts();
  const ORIGIN = `http://${HOST}:${PORTS.pub}`;
  const RESOLVER = `127.0.0.1:${PORTS.dns}`;
  const keys = {};
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clau-lock-'));
  const relay = await startRelay();
  let clau;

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
  const dns = spawn(process.execPath, [path.join(__dirname, 'fake-dns.js'), String(PORTS.dns), path.join(dir, 'records.json')]);
  await new Promise(resolve => dns.stdout.once('data', resolve));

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
  // Confirm as a name's passkey; extra: more of the answer, such as newPassword
  async function confirm(id, name, options, extra) {
    const {body} = await pub('GET', `/api/confirm?id=${id}`);
    return (await pub('POST', '/api/confirm', {id, response: sign(body.challenge || '0'.repeat(48), name, options), ...extra})).body;
  }
  const file = name => path.join(dir, name);
  const stored = () => JSON.parse(fs.readFileSync(file('nostr.json'), 'utf8'));

  async function stop() {
    if (!clau) return;
    const gone = new Promise(resolve => clau.once('exit', resolve));
    clau.kill();
    await gone;
    clau = null;
  }
  async function restart() {
    await stop();
    clau = spawn(process.execPath, [path.join(__dirname, '..', '..', 'server.js')], {
      env: {...process.env, PORT: PORTS.admin, CLAU_PUBLIC_PORT: PORTS.pub, CLAU_HOST_PORT: PORTS.pub, CLAU_DATA: dir}, stdio: ['ignore', 'pipe', 'inherit'],
    });
    await new Promise((resolve, reject) => {
      let out = '';
      clau.once('exit', code => reject(new Error(`Clau stopped while starting (${code})`)));
      clau.stdout.on('data', data => {
        out += data;
        if (/setup on port/.test(out) && /sign-in pages on port/.test(out)) resolve();
      });
    });
  }
  // Start over with an unencrypted key
  async function start({names = ['galetaire'], secretKey = SECRET, hostname = HOST} = {}) {
    await stop();
    fs.writeFileSync(file('settings.json'), JSON.stringify({hostname, resolver: RESOLVER, names: []}));
    fs.writeFileSync(file('nostr.json'), JSON.stringify({secretKey, names, relays: [relay.url], connections: {}}));
    await restart();
  }
  async function close() {
    await stop();
    dns.kill();
    await relay.close();
    fs.rmSync(dir, {recursive: true, force: true});
  }
  return {HOST, PORTS, ORIGIN, RESOLVER, SECRET, keys, relay, admin, pub, sign, confirm, stored, file, start, restart, stop, close};
}

module.exports = {createClau, SECRET};
