'use strict';

const assert = require('assert/strict');
const crypto = require('crypto');
const {test} = require('node:test');
const auth = require('../lib/auth');

const HOST = 'id.galetaire';
const NAME = 'galetaire';
const sha = data => crypto.createHash('sha256').update(data).digest();

// A passkey, its _auth record, and an assertion signed the way a browser does
function setup() {
  const {publicKey, privateKey} = crypto.generateKeyPairSync('ec', {namedCurve: 'P-256'});
  const pem = auth.pemFromSpki(publicKey.export({format: 'der', type: 'spki'}));
  const keyId = crypto.randomBytes(16).toString('base64').replace(/=+$/, '');
  const record = auth.authRecord({fingerprint: auth.sha256hex(pem), keyId, pubKey: pem.split('\n')[1]});
  const zone = {
    [`_idmanager.${NAME}`]: [auth.idManagerRecord(`https://${HOST}/`)],
    [auth.authOwner(NAME, HOST)]: [record],
  };
  const lookupTxt = async name => zone[name] || [];
  const sign = ({challenge, origin = `https://${HOST}`, rpId = HOST, type = 'webauthn.get', flags = 0x05, name = NAME, key = privateKey, pubPem = pem}) => {
    const clientDataJSON = Buffer.from(JSON.stringify({type, challenge: Buffer.from(challenge, 'latin1').toString('base64url'), origin}));
    const authenticatorData = Buffer.concat([sha(rpId), Buffer.from([flags, 0, 0, 0, 1])]);
    const signed = crypto.sign('sha256', Buffer.concat([authenticatorData, sha(clientDataJSON)]), key);
    const b = text => Buffer.from(text, 'latin1').toString('base64');
    const response = {
      domain: b(name), deviceId: b(auth.prefix(name, HOST)), publicKey: b(pubPem), strategy: b('WebAuthnStrategy'),
      signed: signed.toString('base64'), clientDataJSON: clientDataJSON.toString('base64'), authenticatorData: authenticatorData.toString('base64'),
    };
    return b(JSON.stringify(response));
  };
  return {zone, lookupTxt, sign, record};
}

test('records and prefix match handshake-login', () => {
  // prefix = first 16 hex of sha256(name + hostname)
  assert.equal(auth.prefix('galetaire', 'id.galetaire'), crypto.createHash('sha256').update('galetaireid.galetaire').digest('hex').slice(0, 16));
  assert.equal(auth.idManagerRecord('https://id.galetaire/'), 'v=0;url=https://id.galetaire');
  assert.deepEqual(auth.parseRecord('"v=0;url=https://id.galetaire"'), {v: '0', url: 'https://id.galetaire'});
  assert.match(setup().record, /^v=0;fingerprint=[0-9a-f]{64};keyId=[A-Za-z0-9+/]+;pubKey=[A-Za-z0-9+/]+$/);
});

test('a genuine sign-in verifies', async () => {
  const {sign, lookupTxt, record} = setup();
  const challenge = crypto.randomBytes(24).toString('hex');
  assert.deepEqual(await auth.verifyResponse(sign({challenge}), {challenge, lookupTxt, allowV0: true}), {ok: true, version: 0, name: NAME, keyId: record.split('keyId=')[1].split(';')[0], userVerified: true, dnssec: false});
});

test('forgeries and replays are refused', async () => {
  const {sign, lookupTxt, zone} = setup();
  const challenge = 'c'.repeat(48);
  const reason = async (fragment, opts = {}) => (await auth.verifyResponse(fragment, {challenge, lookupTxt, allowV0: true, ...opts})).reason;
  assert.match(await reason(sign({challenge: 'other'})), /challenge/);
  assert.match(await reason(sign({challenge, origin: 'https://evil.example'})), /not at the name's ID manager/);
  assert.match(await reason(sign({challenge, rpId: 'evil.example'})), /RP ID/);
  assert.match(await reason(sign({challenge, type: 'webauthn.create'})), /assertion/);
  assert.match(await reason(sign({challenge, flags: 0x00})), /presence/);
  // Someone else's key, not in the records
  const other = crypto.generateKeyPairSync('ec', {namedCurve: 'P-256'});
  const otherPem = auth.pemFromSpki(other.publicKey.export({format: 'der', type: 'spki'}));
  assert.match(await reason(sign({challenge, key: other.privateKey, pubPem: otherPem})), /not in the name's _auth records/);
  // The right public key claimed, but signed by another key
  assert.match(await reason(sign({challenge, key: other.privateKey})), /signature/);
  // No ID manager record
  delete zone[`_idmanager.${NAME}`];
  assert.match(await reason(sign({challenge})), /_idmanager/);
  assert.match(await reason('not base64 json'), /readable/);
});

test('published records are inspected for the setup page', () => {
  const {record} = setup();
  const ok = auth.inspectAuthRecord(record);
  assert.equal(ok.status, 'ok');
  assert.equal(ok.keyId, record.split('keyId=')[1].split(';')[0]);
  assert.equal(auth.inspectAuthRecord(record.replace(/fingerprint=[0-9a-f]{4}/, 'fingerprint=0000')).status, 'inconsistent');
  assert.equal(auth.inspectAuthRecord(record.replace(/pubKey=.*/, 'pubKey=AAAA')).status, 'unreadable');
  assert.equal(auth.inspectAuthRecord('v=0;fingerprint=ab').status, 'incomplete');
});
