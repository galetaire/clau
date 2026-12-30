'use strict';

// A minimal Nostr relay for tests (NIP-01 over a hand-written WebSocket
// server, since Node only ships a WebSocket client): it keeps events in
// memory and serves REQ filters on ids, kinds, authors, #p and since.
// Usage: const relay = await startRelay(); relay.url; relay.events; relay.close()
// or run it: node test/support/fake-relay.js <port>
const crypto = require('crypto');
const http = require('http');

function frame(text) {
  const data = Buffer.from(text, 'utf8');
  const head = data.length < 126 ? Buffer.from([0x81, data.length])
    : data.length < 65536 ? Buffer.from([0x81, 126, data.length >> 8, data.length & 0xff])
    : Buffer.concat([Buffer.from([0x81, 127]), (() => {
      const b = Buffer.alloc(8);
      b.writeBigUInt64BE(BigInt(data.length));
      return b;
    })()]);
  return Buffer.concat([head, data]);
}

const matches = (f, e) => (!f.ids || f.ids.includes(e.id)) && (!f.kinds || f.kinds.includes(e.kind)) &&
  (!f.authors || f.authors.includes(e.pubkey)) && (!f.since || e.created_at >= f.since) &&
  (!f['#p'] || e.tags.some(t => t[0] === 'p' && f['#p'].includes(t[1])));

function startRelay(port = 0) {
  const events = [];
  const clients = new Set();
  const server = http.createServer((req, res) => res.end('relay'));

  server.on('upgrade', (req, socket) => {
    const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    const client = {socket, subs: new Map(), send: msg => socket.writable && socket.write(frame(JSON.stringify(msg)))};
    clients.add(client);
    let buffer = Buffer.alloc(0);
    socket.on('data', chunk => {
      buffer = Buffer.concat([buffer, chunk]);
      for (;;) {
        if (buffer.length < 2) return;
        const opcode = buffer[0] & 0x0f;
        let length = buffer[1] & 0x7f;
        let offset = 2;
        if (length === 126) {
          if (buffer.length < 4) return;
          length = buffer.readUInt16BE(2);
          offset = 4;
        } else if (length === 127) {
          if (buffer.length < 10) return;
          length = Number(buffer.readBigUInt64BE(2));
          offset = 10;
        }
        const masked = buffer[1] & 0x80;
        const end = offset + (masked ? 4 : 0) + length;
        if (buffer.length < end) return;
        const mask = masked ? buffer.subarray(offset, offset + 4) : null;
        const payload = Buffer.from(buffer.subarray(end - length, end));
        if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
        buffer = buffer.subarray(end);
        if (opcode === 0x8) return socket.end();
        if (opcode === 0x1) receive(client, payload.toString('utf8'));
      }
    });
    socket.on('close', () => clients.delete(client));
    socket.on('error', () => clients.delete(client));
  });

  function receive(client, text) {
    let msg;
    try {
      msg = JSON.parse(text);
    } catch (e) {
      return;
    }
    const [type, ...rest] = msg;
    if (type === 'EVENT') {
      const event = rest[0];
      events.push(event);
      client.send(['OK', event.id, true, '']);
      for (const c of clients) {
        for (const [sub, filters] of c.subs) if (filters.some(f => matches(f, event))) c.send(['EVENT', sub, event]);
      }
    } else if (type === 'REQ') {
      const [sub, ...filters] = rest;
      client.subs.set(sub, filters);
      for (const e of events) if (filters.some(f => matches(f, e))) client.send(['EVENT', sub, e]);
      client.send(['EOSE', sub]);
    } else if (type === 'CLOSE') {
      client.subs.delete(rest[0]);
    }
  }

  return new Promise(resolve => server.listen(port, '127.0.0.1', () => resolve({
    url: `ws://127.0.0.1:${server.address().port}`,
    events,
    clients,
    // Drop every connection (to test reconnecting)
    disconnect() {
      for (const c of clients) c.socket.destroy();
      clients.clear();
    },
    close() {
      for (const c of clients) c.socket.destroy();
      return new Promise(done => server.close(done));
    },
  })));
}

module.exports = {startRelay};

if (require.main === module) {
  startRelay(Number(process.argv[2] || 7777)).then(relay => console.log(`fake relay on ${relay.url}`));
}
