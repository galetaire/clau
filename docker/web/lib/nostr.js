'use strict';

// Nostr cryptography with Node's standard library only:
// - BIP-340 Schnorr signatures over secp256k1 (Node's crypto has the curve but
//   not Schnorr): key and nonce points come from Node's ECDH, verification
//   uses the BigInt arithmetic below;
// - events (NIP-01): id, signing, verification;
// - NIP-44 version 2 and NIP-04 encryption;
// - bech32 npub / nsec (NIP-19).
// Checked against the BIP-340 and NIP-44 test vectors (test/nostr.test.js).
const crypto = require('crypto');

// ---------- secp256k1 ----------

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

const mod = (a, m = P) => ((a % m) + m) % m;
function pow(base, exp, m = P) {
  let result = 1n;
  base = mod(base, m);
  for (; exp > 0n; exp >>= 1n) {
    if (exp & 1n) result = (result * base) % m;
    base = (base * base) % m;
  }
  return result;
}
const toInt = bytes => BigInt(`0x${Buffer.from(bytes).toString('hex') || '0'}`);
const toBytes = n => Buffer.from(n.toString(16).padStart(64, '0'), 'hex');

// Jacobian points [X, Y, Z]; Z = 0 is the point at infinity
const INF = [0n, 1n, 0n];
function double([x, y, z]) {
  if (z === 0n || y === 0n) return INF;
  const a = (x * x) % P;
  const b = (y * y) % P;
  const c = (b * b) % P;
  const d = mod(2n * ((x + b) ** 2n - a - c));
  const e = (3n * a) % P;
  const x3 = mod(e * e - 2n * d);
  return [x3, mod(e * (d - x3) - 8n * c), mod(2n * y * z)];
}
function add(p1, p2) {
  if (p1[2] === 0n) return p2;
  if (p2[2] === 0n) return p1;
  const [x1, y1, z1] = p1;
  const [x2, y2, z2] = p2;
  const z1z1 = (z1 * z1) % P;
  const z2z2 = (z2 * z2) % P;
  const u1 = (x1 * z2z2) % P;
  const u2 = (x2 * z1z1) % P;
  const s1 = (y1 * z2 * z2z2) % P;
  const s2 = (y2 * z1 * z1z1) % P;
  const h = mod(u2 - u1);
  const r = mod(2n * (s2 - s1));
  if (h === 0n) return r === 0n ? double(p1) : INF;
  const i = (4n * h * h) % P;
  const j = (h * i) % P;
  const v = (u1 * i) % P;
  const x3 = mod(r * r - j - 2n * v);
  return [x3, mod(r * (v - x3) - 2n * s1 * j), mod(((z1 + z2) ** 2n - z1z1 - z2z2) * h)];
}
function multiply(point, k) {
  let result = INF;
  for (let i = BigInt(k.toString(2).length) - 1n; i >= 0n; i--) {
    result = double(result);
    if ((k >> i) & 1n) result = add(result, point);
  }
  return result;
}
function affine([x, y, z]) {
  if (z === 0n) return null;
  const zinv = pow(z, P - 2n);
  const zinv2 = (zinv * zinv) % P;
  return {x: (x * zinv2) % P, y: (y * zinv2 * zinv) % P};
}

// The point with x and an even y (BIP-340 lift_x), or null
function liftX(x) {
  if (x >= P) return null;
  const c = mod(x ** 3n + 7n);
  const y = pow(c, (P + 1n) / 4n);
  if ((y * y) % P !== c) return null;
  return {x, y: y & 1n ? P - y : y};
}

// d·G for a 32-byte secret, through OpenSSL: {x, y}
function basePoint(secret) {
  const ecdh = crypto.createECDH('secp256k1');
  ecdh.setPrivateKey(secret);
  const point = ecdh.getPublicKey();
  return {x: toInt(point.subarray(1, 33)), y: toInt(point.subarray(33))};
}

function checkSecret(secret) {
  const d = toInt(secret);
  if (Buffer.from(secret).length !== 32 || d < 1n || d >= N) throw new Error('invalid secret key');
  return d;
}

const sha256 = data => crypto.createHash('sha256').update(data).digest();
const tagHashes = {};
function taggedHash(tag, ...parts) {
  tagHashes[tag] = tagHashes[tag] || sha256(Buffer.from(tag));
  return sha256(Buffer.concat([tagHashes[tag], tagHashes[tag], ...parts.map(p => Buffer.from(p))]));
}

// The x-only public key (32 bytes) of a secret key
function publicKey(secret) {
  checkSecret(secret);
  return toBytes(basePoint(secret).x);
}

// BIP-340 signature (64 bytes) of a message with a secret key
function schnorrSign(message, secret, aux = crypto.randomBytes(32)) {
  const d0 = checkSecret(secret);
  const point = basePoint(Buffer.from(secret));
  const d = point.y & 1n ? N - d0 : d0;
  const px = toBytes(point.x);
  const t = Buffer.from(toBytes(d).map((byte, i) => byte ^ taggedHash('BIP0340/aux', aux)[i]));
  const k0 = mod(toInt(taggedHash('BIP0340/nonce', t, px, message)), N);
  if (k0 === 0n) throw new Error('signing failed');
  const r = basePoint(toBytes(k0));
  const k = r.y & 1n ? N - k0 : k0;
  const rx = toBytes(r.x);
  const e = mod(toInt(taggedHash('BIP0340/challenge', rx, px, message)), N);
  return Buffer.concat([rx, toBytes(mod(k + e * d, N))]);
}

// BIP-340 verification: true or false, never throws
function schnorrVerify(signature, message, pubkey) {
  try {
    signature = Buffer.from(signature);
    if (signature.length !== 64 || Buffer.from(pubkey).length !== 32) return false;
    const point = liftX(toInt(pubkey));
    if (!point) return false;
    const r = toInt(signature.subarray(0, 32));
    const s = toInt(signature.subarray(32));
    if (r >= P || s >= N) return false;
    const e = mod(toInt(taggedHash('BIP0340/challenge', signature.subarray(0, 32), pubkey, message)), N);
    // R = s·G − e·P
    const sg = multiply([GX, GY, 1n], s);
    const ep = multiply([point.x, point.y, 1n], e);
    const result = affine(add(sg, [ep[0], mod(-ep[1]), ep[2]]));
    return !!result && !(result.y & 1n) && result.x === r;
  } catch (e) {
    return false;
  }
}

// The unhashed x coordinate of secret·pubkey (NIP-04 and NIP-44 both use it)
function sharedX(secret, pubkey) {
  checkSecret(secret);
  const point = liftX(toInt(Buffer.from(pubkey, 'hex')));
  if (Buffer.from(pubkey, 'hex').length !== 32 || !point) throw new Error('invalid public key');
  const ecdh = crypto.createECDH('secp256k1');
  ecdh.setPrivateKey(Buffer.from(secret));
  return ecdh.computeSecret(Buffer.concat([Buffer.from([2]), toBytes(point.x)]));
}

// ---------- events (NIP-01) ----------

const HEX64 = /^[0-9a-f]{64}$/;
const eventHash = e => sha256(Buffer.from(JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content]), 'utf8'));

// A complete, signed event from {kind, content, tags, created_at}
function finalizeEvent(template, secret) {
  const event = {
    pubkey: publicKey(secret).toString('hex'),
    created_at: template.created_at ?? Math.floor(Date.now() / 1000),
    kind: template.kind,
    tags: template.tags || [],
    content: template.content ?? '',
  };
  const id = eventHash(event);
  return {id: id.toString('hex'), ...event, sig: schnorrSign(id, secret).toString('hex')};
}

// The shape NIP-01 requires, so a template from a client can be signed
function checkTemplate(t) {
  if (!t || typeof t !== 'object') return 'not an event';
  if (!Number.isInteger(t.kind) || t.kind < 0 || t.kind > 65535) return 'kind must be an integer from 0 to 65535';
  if (typeof t.content !== 'string') return 'content must be a string';
  if (!Array.isArray(t.tags) || !t.tags.every(tag => Array.isArray(tag) && tag.every(v => typeof v === 'string'))) return 'tags must be arrays of strings';
  if (t.created_at !== undefined && (!Number.isSafeInteger(t.created_at) || t.created_at < 0)) return 'created_at must be a unix time in seconds';
  return '';
}

function verifyEvent(event) {
  if (!event || !HEX64.test(event.id) || !HEX64.test(event.pubkey) || !/^[0-9a-f]{128}$/.test(event.sig)) return false;
  if (checkTemplate(event) || !Number.isSafeInteger(event.created_at)) return false;
  const id = eventHash(event);
  return id.toString('hex') === event.id && schnorrVerify(Buffer.from(event.sig, 'hex'), id, Buffer.from(event.pubkey, 'hex'));
}

// ---------- NIP-44 version 2 ----------

const hmac = (key, ...data) => crypto.createHmac('sha256', key).update(Buffer.concat(data)).digest();

function conversationKey(secret, pubkey) {
  return hmac(Buffer.from('nip44-v2'), sharedX(secret, pubkey)); // HKDF-extract
}

function messageKeys(convKey, nonce) {
  if (convKey.length !== 32 || nonce.length !== 32) throw new Error('invalid key or nonce length');
  // HKDF-expand to 76 bytes
  const blocks = [];
  let previous = Buffer.alloc(0);
  for (let i = 1; i <= 3; i++) {
    previous = hmac(convKey, previous, nonce, Buffer.from([i]));
    blocks.push(previous);
  }
  const keys = Buffer.concat(blocks).subarray(0, 76);
  return {chachaKey: keys.subarray(0, 32), chachaNonce: keys.subarray(32, 44), hmacKey: keys.subarray(44, 76)};
}

function paddedLength(length) {
  if (length <= 32) return 32;
  const nextPower = 2 ** (Math.floor(Math.log2(length - 1)) + 1);
  const chunk = nextPower <= 256 ? 32 : nextPower / 8;
  return chunk * (Math.floor((length - 1) / chunk) + 1);
}

function pad(text) {
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.length < 1 || bytes.length > 0xffffffff) throw new Error('invalid plaintext length');
  const prefix = bytes.length >= 65536 ? Buffer.alloc(6) : Buffer.alloc(2);
  if (bytes.length >= 65536) prefix.writeUInt32BE(bytes.length, 2);
  else prefix.writeUInt16BE(bytes.length);
  return Buffer.concat([prefix, bytes, Buffer.alloc(paddedLength(bytes.length) - bytes.length)]);
}

function unpad(padded) {
  let length = padded.readUInt16BE(0);
  let prefix = 2;
  if (length === 0) {
    length = padded.readUInt32BE(2);
    prefix = 6;
    if (length < 65536) throw new Error('invalid padding');
  }
  const bytes = padded.subarray(prefix, prefix + length);
  if (length === 0 || bytes.length !== length || padded.length !== prefix + paddedLength(length)) throw new Error('invalid padding');
  return bytes.toString('utf8');
}

const chacha20 = (key, nonce, data) => {
  // OpenSSL's chacha20 IV: a 4-byte little-endian counter (0) then the 12-byte nonce
  const cipher = crypto.createCipheriv('chacha20', key, Buffer.concat([Buffer.alloc(4), nonce]));
  return Buffer.concat([cipher.update(data), cipher.final()]);
};

function nip44Encrypt(text, convKey, nonce = crypto.randomBytes(32)) {
  const {chachaKey, chachaNonce, hmacKey} = messageKeys(convKey, nonce);
  const ciphertext = chacha20(chachaKey, chachaNonce, pad(text));
  return Buffer.concat([Buffer.from([2]), nonce, ciphertext, hmac(hmacKey, nonce, ciphertext)]).toString('base64');
}

const MAX_PAYLOAD = 512 * 1024; // far above anything a signer sees

function nip44Decrypt(payload, convKey) {
  payload = String(payload);
  if (!payload.length || payload[0] === '#') throw new Error('unknown encryption version');
  if (payload.length < 132 || payload.length > MAX_PAYLOAD) throw new Error('invalid payload size');
  const data = Buffer.from(payload, 'base64');
  if (data.length < 99) throw new Error('invalid data size');
  if (data[0] !== 2) throw new Error(`unknown encryption version ${data[0]}`);
  const nonce = data.subarray(1, 33);
  const ciphertext = data.subarray(33, data.length - 32);
  const mac = data.subarray(data.length - 32);
  const {chachaKey, chachaNonce, hmacKey} = messageKeys(convKey, nonce);
  if (!crypto.timingSafeEqual(hmac(hmacKey, nonce, ciphertext), mac)) throw new Error('invalid MAC');
  return unpad(chacha20(chachaKey, chachaNonce, ciphertext));
}

// ---------- NIP-04 (legacy, still asked for by some apps) ----------

function nip04Encrypt(secret, pubkey, text) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', sharedX(secret, pubkey), iv);
  return `${Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]).toString('base64')}?iv=${iv.toString('base64')}`;
}

function nip04Decrypt(secret, pubkey, payload) {
  const [data, iv] = String(payload).split('?iv=');
  if (!data || !iv) throw new Error('not a NIP-04 payload');
  const decipher = crypto.createDecipheriv('aes-256-cbc', sharedX(secret, pubkey), Buffer.from(iv, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]).toString('utf8');
}

// ---------- bech32 (BIP-173), for npub and nsec (NIP-19) ----------

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= GEN[i];
  }
  return chk;
}
const hrpExpand = hrp => [...hrp].map(c => c.charCodeAt(0) >> 5).concat([0], [...hrp].map(c => c.charCodeAt(0) & 31));

function convertBits(data, from, to, padBits) {
  let acc = 0;
  let bits = 0;
  const out = [];
  for (const value of data) {
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & ((1 << to) - 1));
    }
  }
  if (padBits) {
    if (bits) out.push((acc << (to - bits)) & ((1 << to) - 1));
  } else if (bits >= from || ((acc << (to - bits)) & ((1 << to) - 1))) {
    return null;
  }
  return out;
}

function bech32Encode(hrp, hex) {
  const data = convertBits([...Buffer.from(hex, 'hex')], 8, 5, true);
  const mod32 = polymod(hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0])) ^ 1;
  const checksum = [0, 1, 2, 3, 4, 5].map(i => (mod32 >> (5 * (5 - i))) & 31);
  return `${hrp}1${data.concat(checksum).map(v => CHARSET[v]).join('')}`;
}

// The 32-byte hex inside an npub/nsec, or null
function bech32Decode(hrp, text) {
  const str = String(text || '').trim().toLowerCase();
  const sep = str.lastIndexOf('1');
  if (str.slice(0, sep) !== hrp) return null;
  const data = [...str.slice(sep + 1)].map(c => CHARSET.indexOf(c));
  if (data.length < 6 || data.includes(-1) || polymod(hrpExpand(hrp).concat(data)) !== 1) return null;
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  return bytes && bytes.length === 32 ? Buffer.from(bytes).toString('hex') : null;
}

const npub = hex => bech32Encode('npub', hex);
// The key in a _nostr record's TXT value (pk=, an npub or hex), as hex, or null
function recordKey(value) {
  if (!/^\s*v=nostr1\s*;/.test(value)) return null;
  const pk = ((/(?:^|;)\s*pk=([^;\s]*)/i.exec(value) || [])[1] || '').toLowerCase();
  return /^[0-9a-f]{64}$/.test(pk) ? pk : bech32Decode('npub', pk);
}
const nsec = hex => bech32Encode('nsec', hex);

module.exports = {
  publicKey, schnorrSign, schnorrVerify, sharedX,
  finalizeEvent, verifyEvent, checkTemplate, eventHash,
  conversationKey, messageKeys, paddedLength, nip44Encrypt, nip44Decrypt,
  nip04Encrypt, nip04Decrypt,
  bech32Encode, bech32Decode, npub, nsec, recordKey,
};
