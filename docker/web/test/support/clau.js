'use strict';

// A running Clau (server.js) for tests, with a stand-in relay and a resolver
// that answers at once that there are no records.
const {spawn} = require('child_process');
const dgram = require('dgram');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const {startRelay} = require('./fake-relay');

const HOST = 'id.localhost';
const SECRET = '67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa';

// Free ports from the system (random ones can fall in ranges Windows reserves),
// held together so they differ
async function freePorts() {
  const servers = [net.createServer(), net.createServer()];
  await Promise.all(servers.map(s => new Promise((resolve, reject) => s.once('error', reject).listen(0, resolve))));
  const [admin, pub] = servers.map(s => s.address().port);
  await Promise.all(servers.map(s => new Promise(resolve => s.close(resolve))));
  return {admin, pub};
}

async function startResolver() {
  const server = dgram.createSocket('udp4');
  server.on('message', (query, from) => {
    const answer = Buffer.from(query);
    answer.writeUInt16BE(0x81a0, 2); // a validated answer, without records
    server.send(answer, from.port, from.address);
  });
  await new Promise(resolve => server.bind(0, '127.0.0.1', resolve));
  return server;
}

async function createClau() {
  const PORTS = await freePorts();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clau-lock-'));
  const relay = await startRelay();
  const resolver = await startResolver();
  let clau;

  let session = '';
  async function call(which, method, route, body) {
    const res = await fetch(`http://127.0.0.1:${PORTS[which]}${route}`, {
      method, headers: {'Content-Type': 'application/json', 'X-Clau': '1', ...(which === 'admin' && session ? {'X-Clau-Session': session} : {})}, body: body && JSON.stringify(body),
    });
    return {status: res.status, body: await res.json()};
  }
  const admin = (...args) => call('admin', ...args);
  const pub = (...args) => call('pub', ...args);

  const use = token => (session = token);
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
  // Start over: nostr is nostr.json's content
  async function start(nostr = {secretKey: SECRET, names: ['galetaire'], relays: [relay.url], connections: {}}) {
    await stop();
    use('');
    fs.rmSync(file('login.json'), {force: true});
    fs.writeFileSync(file('settings.json'), JSON.stringify({hostname: HOST, resolver: `127.0.0.1:${resolver.address().port}`, names: []}));
    fs.writeFileSync(file('nostr.json'), JSON.stringify(nostr));
    await restart();
  }
  async function close() {
    await stop();
    await relay.close();
    resolver.close();
    fs.rmSync(dir, {recursive: true, force: true});
  }
  return {PORTS, SECRET, relay, admin, pub, use, stored, file, start, restart, stop, close};
}

module.exports = {createClau, SECRET};
