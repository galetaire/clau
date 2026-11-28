'use strict';

// A stand-in Handshake resolver for local testing: answers TXT queries from a
// JSON file {"name": ["value", ...]}, re-read on every query, with the AD flag.
// Usage: node test/support/fake-dns.js <port> <records.json>
const dgram = require('dgram');
const fs = require('fs');

const [port, file] = process.argv.slice(2);
const server = dgram.createSocket('udp4');

function readName(buf, off) {
  const labels = [];
  while (buf[off]) {
    labels.push(buf.toString('latin1', off + 1, off + 1 + buf[off]));
    off += buf[off] + 1;
  }
  return {name: labels.join('.').toLowerCase(), end: off + 1};
}

server.on('message', (msg, rinfo) => {
  const {name, end} = readName(msg, 12);
  const type = msg.readUInt16BE(end);
  let records = {};
  try {
    records = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    // no file yet: nothing published
  }
  const values = type === 16 ? records[name] || [] : [];
  const answers = values.map(value => {
    const bytes = Buffer.from(value, 'utf8');
    const strings = [];
    for (let i = 0; i < bytes.length; i += 255) {
      const chunk = bytes.subarray(i, i + 255);
      strings.push(Buffer.from([chunk.length]), chunk);
    }
    const rdata = Buffer.concat(strings);
    const head = Buffer.alloc(12);
    head.writeUInt16BE(0xc00c, 0);
    head.writeUInt16BE(16, 2);
    head.writeUInt16BE(1, 4);
    head.writeUInt32BE(300, 6);
    head.writeUInt16BE(rdata.length, 10);
    return Buffer.concat([head, rdata]);
  });
  const header = Buffer.from(msg.subarray(0, 12));
  // QR, RD, RA and AD (validated), NOERROR
  header.writeUInt16BE(0x81a0, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(answers.length, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);
  server.send(Buffer.concat([header, msg.subarray(12, end + 4), ...answers]), rinfo.port, rinfo.address);
});
server.bind(Number(port), '127.0.0.1', () => console.log(`fake DNS on 127.0.0.1:${port}, records from ${file}`));
