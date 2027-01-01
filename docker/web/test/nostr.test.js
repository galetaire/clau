'use strict';

// Clau's Nostr cryptography against the published test vectors:
// BIP-340 (bitcoin/bips, bip-0340/test-vectors.csv) and NIP-44
// (paulmillr/nip44, nip44.vectors.json, sha256 269ed0f6…5040 as in NIP-44).
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const {test} = require('node:test');
const nostr = require('../lib/nostr');

const hex = s => Buffer.from(s, 'hex');
const support = file => path.join(__dirname, 'support', file);

test('BIP-340 test vectors', () => {
  const rows = fs.readFileSync(support('bip340-vectors.csv'), 'utf8').trim().split(/\r?\n/).slice(1).map(line => line.split(','));
  assert.ok(rows.length >= 15);
  for (const [index, secret, pubkey, aux, message, signature, result] of rows) {
    const label = `vector ${index}`;
    if (secret) {
      assert.equal(nostr.publicKey(hex(secret)).toString('hex'), pubkey.toLowerCase(), label);
      assert.equal(nostr.schnorrSign(hex(message), hex(secret), hex(aux)).toString('hex'), signature.toLowerCase(), label);
    }
    assert.equal(nostr.schnorrVerify(hex(signature), hex(message), hex(pubkey)), result === 'TRUE', label);
  }
});

const vectors = JSON.parse(fs.readFileSync(support('nip44.vectors.json'), 'utf8')).v2;

test('the NIP-44 vectors file is the one NIP-44 names', () => {
  const sum = crypto.createHash('sha256').update(fs.readFileSync(support('nip44.vectors.json'))).digest('hex');
  assert.equal(sum, '269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040');
});

test('NIP-44: conversation keys, message keys, padding', () => {
  for (const v of vectors.valid.get_conversation_key) {
    assert.equal(nostr.conversationKey(hex(v.sec1), v.pub2).toString('hex'), v.conversation_key);
  }
  const {conversation_key: ck, keys} = vectors.valid.get_message_keys;
  for (const k of keys) {
    const m = nostr.messageKeys(hex(ck), hex(k.nonce));
    assert.deepEqual([m.chachaKey, m.chachaNonce, m.hmacKey].map(b => b.toString('hex')), [k.chacha_key, k.chacha_nonce, k.hmac_key]);
  }
  for (const [length, padded] of vectors.valid.calc_padded_len) assert.equal(nostr.paddedLength(length), padded, `length ${length}`);
});

test('NIP-44: encrypt and decrypt', () => {
  for (const v of vectors.valid.encrypt_decrypt) {
    const pub2 = nostr.publicKey(hex(v.sec2)).toString('hex');
    const pub1 = nostr.publicKey(hex(v.sec1)).toString('hex');
    assert.equal(nostr.conversationKey(hex(v.sec1), pub2).toString('hex'), v.conversation_key);
    assert.equal(nostr.nip44Encrypt(v.plaintext, hex(v.conversation_key), hex(v.nonce)), v.payload);
    assert.equal(nostr.nip44Decrypt(v.payload, nostr.conversationKey(hex(v.sec2), pub1)), v.plaintext);
  }
  const sha = s => crypto.createHash('sha256').update(s).digest('hex');
  for (const v of vectors.valid.encrypt_decrypt_long_msg) {
    const plaintext = v.pattern.repeat(v.repeat);
    assert.equal(sha(plaintext), v.plaintext_sha256);
    const payload = nostr.nip44Encrypt(plaintext, hex(v.conversation_key), hex(v.nonce));
    assert.equal(sha(payload), v.payload_sha256);
  }
});

test('NIP-44: invalid inputs are refused', () => {
  for (const v of vectors.invalid.get_conversation_key) {
    assert.throws(() => nostr.conversationKey(hex(v.sec1), v.pub2), Error, v.note);
  }
  for (const v of vectors.invalid.decrypt) {
    assert.throws(() => nostr.nip44Decrypt(v.payload, hex(v.conversation_key)), Error, v.note);
  }
  // The vectors file predates NIP-44's extended length prefix, so it still lists
  // 65536 and up as invalid; the NIP now allows them (see the next test)
  assert.throws(() => nostr.nip44Encrypt('', crypto.randomBytes(32)), Error, 'empty message');
});

test('NIP-44: extended length prefix vectors from the NIP', () => {
  const sha = s => crypto.createHash('sha256').update(s).digest('hex');
  const key = hex('c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d');
  const nonce = hex('0000000000000000000000000000000000000000000000000000000000000001');
  for (const [length, plaintextSha, payloadSha] of [
    [65535, '6e1bebca6a8229364a162a72ef064826c4cd7457bf54f190ef782bd9deff3e42', '6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84'],
    [65536, 'bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a', 'b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616'],
    [65537, '008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430', 'eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435'],
  ]) {
    const plaintext = 'a'.repeat(length);
    assert.equal(sha(plaintext), plaintextSha);
    const payload = nostr.nip44Encrypt(plaintext, key, nonce);
    assert.equal(sha(payload), payloadSha, `length ${length}`);
    assert.equal(nostr.nip44Decrypt(payload, key), plaintext);
  }
});

test('events: signed, verified, and tampering detected', () => {
  const secret = crypto.randomBytes(32);
  const event = nostr.finalizeEvent({kind: 1, content: 'hello "nostr"\n', tags: [['t', 'handshake']], created_at: 1790000000}, secret);
  assert.equal(event.pubkey, nostr.publicKey(secret).toString('hex'));
  assert.ok(nostr.verifyEvent(event));
  assert.ok(!nostr.verifyEvent({...event, content: 'changed'}));
  assert.ok(!nostr.verifyEvent({...event, sig: '00'.repeat(64)}));
  assert.equal(nostr.checkTemplate({kind: 1.5, content: '', tags: []}), 'kind must be an integer from 0 to 65535');
  assert.equal(nostr.checkTemplate({kind: 1, content: '', tags: [['p', 1]]}), 'tags must be arrays of strings');
});

test('NIP-04 round trip, both ways', () => {
  const a = crypto.randomBytes(32);
  const b = crypto.randomBytes(32);
  const payload = nostr.nip04Encrypt(a, nostr.publicKey(b).toString('hex'), 'secret ünïcode');
  assert.match(payload, /\?iv=/);
  assert.equal(nostr.nip04Decrypt(b, nostr.publicKey(a).toString('hex'), payload), 'secret ünïcode');
});

test('the key in a _nostr record, as npub or hex', () => {
  const hex = '42a819c635a6b6ea09e62dff3cc78bdf08b4d00a4b037893e0acd569f6f68978';
  const npub = 'npub1g25pn33456mw5z0x9hlne3utmuytf5q2fvph3ylq4n2knahk39uq6er745';
  assert.equal(nostr.recordKey(`v=nostr1;pk=${hex};relays=wss://nos.lol`), hex);
  assert.equal(nostr.recordKey(`v=nostr1;pk=${npub};inbox=wss://nos.lol`), hex);
  assert.equal(nostr.recordKey(`v=nostr1; PK=${npub.toUpperCase()}`), hex);
  assert.equal(nostr.recordKey(`v=nostr1;pk=${npub.replace('g25p', 'g25q')}`), null);
  assert.equal(nostr.recordKey(`v=nostr1;pk=${nostr.nsec(hex)}`), null);
  assert.equal(nostr.recordKey(`v=nostr2;pk=${npub}`), null);
  assert.equal(nostr.recordKey('v=nostr1;'), null);
});

test('npub and nsec', () => {
  // NIP-19's example
  const pk = '3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d';
  assert.equal(nostr.npub(pk), 'npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6');
  assert.equal(nostr.bech32Decode('npub', 'npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6'), pk);
  const sk = '67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa';
  assert.equal(nostr.nsec(sk), 'nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5');
  assert.equal(nostr.bech32Decode('nsec', nostr.nsec(sk)), sk);
  assert.equal(nostr.bech32Decode('npub', nostr.nsec(sk)), null);
  assert.equal(nostr.bech32Decode('npub', 'npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w7'), null);
});
