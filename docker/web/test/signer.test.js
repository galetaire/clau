'use strict';

// Clau's NIP-46 signer end to end, over a real WebSocket to a stand-in relay,
// with a small NIP-46 client written from the spec. The passkey check is
// stubbed: approval with "good" passes (auth.test.js and v1.test.js test the
// real one).
const assert = require('assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {test, before, after} = require('node:test');
const nostr = require('../lib/nostr');
const {createSigner, parseNostrConnect} = require('../lib/signer');
const {startRelay} = require('./support/fake-relay');

let relay;
let signer;
let dataDir;
const passkeyChecks = [];

before(async () => {
  relay = await startRelay();
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clau-signer-'));
  signer = createSigner({
    dataDir,
    origin: () => 'https://id.example',
    verifyPasskey: async (fragment, {challenge, names}) => {
      passkeyChecks.push({challenge, names});
      return fragment === 'good' ? {ok: true, name: names[0], keyId: 'KEYID'} : {ok: false, reason: 'bad passkey'};
    },
    log: {error: () => {}},
  });
  signer.setKey({generate: true});
  signer.configure({name: 'galetaire', relays: [relay.url]});
  signer.start();
});

after(async () => {
  signer.stop();
  await relay.close();
});

// A NIP-46 client: its own key, a subscription for answers, and requests
async function client({scheme = 'nip44'} = {}) {
  const key = crypto.randomBytes(32);
  const pk = nostr.publicKey(key).toString('hex');
  const ws = new WebSocket(relay.url);
  const inbox = [];
  const waiters = [];
  ws.onmessage = m => {
    const [type, , event] = JSON.parse(m.data);
    if (type !== 'EVENT') return;
    assert.ok(nostr.verifyEvent(event), 'the signer\'s events are validly signed');
    const text = String(event.content).includes('?iv=')
      ? nostr.nip04Decrypt(key, event.pubkey, event.content)
      : nostr.nip44Decrypt(event.content, nostr.conversationKey(key, event.pubkey));
    const message = {...JSON.parse(text), author: event.pubkey};
    inbox.push(message);
    for (const w of waiters.splice(0)) w();
  };
  await new Promise(resolve => (ws.onopen = resolve));
  ws.send(JSON.stringify(['REQ', 'answers', {kinds: [24133], '#p': [pk]}]));
  const next = async (match, ms = 5000) => {
    const deadline = Date.now() + ms;
    for (;;) {
      const i = inbox.findIndex(match);
      if (i >= 0) return inbox.splice(i, 1)[0];
      if (Date.now() > deadline) throw new Error('no answer');
      await new Promise(resolve => {
        waiters.push(resolve);
        setTimeout(resolve, 100);
      });
    }
  };
  const status = signer.status();
  const request = async (method, params = []) => {
    const id = crypto.randomBytes(6).toString('hex');
    const text = JSON.stringify({id, method, params});
    const content = scheme === 'nip04' ? nostr.nip04Encrypt(key, status.pubkey, text)
      : nostr.nip44Encrypt(text, nostr.conversationKey(key, status.pubkey));
    ws.send(JSON.stringify(['EVENT', nostr.finalizeEvent({kind: 24133, content, tags: [['p', status.pubkey]]}, key)]));
    return next(m => m.id === id);
  };
  return {key, pk, request, next, close: () => ws.close()};
}

const waitOpen = async () => {
  for (let i = 0; i < 50 && !signer.status().relayStatus.every(r => r.status === 'open'); i++) await new Promise(r => setTimeout(r, 100));
};

test('the key is kept in a file only Clau can read', {skip: process.platform === 'win32'}, () => {
  assert.equal(fs.statSync(path.join(dataDir, 'nostr.json')).mode & 0o777, 0o600);
});

test('a bunker link, approved with the passkey, connects an app that can then do everything', async () => {
  await waitOpen();
  const approval = signer.newApproval({type: 'link'});
  assert.equal(approval.name, 'galetaire');
  assert.deepEqual(approval.names, ['galetaire']);
  assert.equal((await signer.approve(approval.id, 'bad')).ok, false);
  const {bunker} = await signer.approve(approval.id, 'good');
  assert.deepEqual(passkeyChecks.at(-1), {challenge: approval.challenge, names: ['galetaire']});
  const url = new URL(bunker.replace('bunker://', 'https://'));
  const {pubkey} = signer.status();
  assert.equal(url.hostname, pubkey);
  assert.deepEqual(url.searchParams.getAll('relay'), [relay.url]);

  const app = await client();
  const metadata = JSON.stringify({name: 'Test app', url: 'https://app.example'});
  assert.equal((await app.request('connect', [pubkey, url.searchParams.get('secret'), '', metadata])).result, 'ack');
  assert.equal(signer.status().connections[0].name, 'Test app');
  assert.equal((await app.request('get_public_key')).result, pubkey);
  assert.equal((await app.request('ping')).result, 'pong');

  const signed = JSON.parse((await app.request('sign_event', [JSON.stringify({kind: 1, content: 'hi from Clau', tags: [], created_at: 1790000000})])).result);
  assert.equal(signed.pubkey, pubkey);
  assert.equal(signed.created_at, 1790000000);
  assert.ok(nostr.verifyEvent(signed));
  assert.match((await app.request('sign_event', ['{"kind": "one"}'])).error, /kind must be an integer/);

  const friend = crypto.randomBytes(32);
  const friendPk = nostr.publicKey(friend).toString('hex');
  const ciphertext = (await app.request('nip44_encrypt', [friendPk, 'for your eyes'])).result;
  assert.equal(nostr.nip44Decrypt(ciphertext, nostr.conversationKey(friend, pubkey)), 'for your eyes');
  assert.equal((await app.request('nip44_decrypt', [friendPk, ciphertext])).result, 'for your eyes');
  const old = (await app.request('nip04_encrypt', [friendPk, 'legacy'])).result;
  assert.equal(nostr.nip04Decrypt(friend, pubkey, old), 'legacy');
  assert.equal((await app.request('nip04_decrypt', [friendPk, old])).result, 'legacy');
  assert.deepEqual(JSON.parse((await app.request('switch_relays')).result), [relay.url]);
  assert.match((await app.request('create_account')).error, /doesn’t support/);

  assert.ok(signer.status().activity.some(a => a.method === 'sign_event' && a.detail === 'kind 1'));
  assert.equal((await app.request('logout')).result, 'ack');
  assert.match((await app.request('get_public_key')).error, /isn’t connected/);
  app.close();
});

test('a used or unknown link gets an approval link, and the app is answered once approved', async () => {
  const app = await client();
  const {pubkey} = signer.status();
  const id = crypto.randomBytes(6).toString('hex');
  const pending = app.request('connect', [pubkey, 'not-a-valid-secret']);
  const challenge = await pending;
  assert.equal(challenge.result, 'auth_url');
  const approvalUrl = new URL(challenge.error);
  assert.equal(approvalUrl.origin, 'https://id.example');
  const approvalId = new URLSearchParams(approvalUrl.hash.split('?')[1]).get('id');
  assert.equal(signer.approvalView(approvalId).type, 'connect');
  assert.equal((await signer.approve(approvalId, 'good')).ok, true);
  // The same request id now gets "ack"
  assert.equal((await app.next(m => m.id === challenge.id && m.result === 'ack')).result, 'ack');
  assert.equal(signer.status().connections.find(c => c.pubkey === app.pk).approvedWith, 'KEYID');
  assert.equal((await app.request('get_public_key')).result, pubkey);
  signer.removeConnection(app.pk);
  assert.match((await app.request('get_public_key')).error, /isn’t connected/);
  app.close();
  void id;
});

test('denying an approval answers the app with an error', async () => {
  const app = await client();
  const challenge = await app.request('connect', [signer.status().pubkey, '']);
  const approvalId = new URLSearchParams(new URL(challenge.error).hash.split('?')[1]).get('id');
  signer.deny(approvalId);
  assert.equal((await app.next(m => m.id === challenge.id && m.error)).error, 'Refused in Clau.');
  assert.throws(() => signer.approvalView(approvalId), /expired/);
  app.close();
});

test('a nostrconnect link, approved with the passkey, gets the secret back from the signer', async () => {
  const app = await client();
  const uri = `nostrconnect://${app.pk}?relay=${encodeURIComponent(relay.url)}&secret=s3cret&perms=sign_event%3A1&name=Phone+app`;
  const approval = signer.newApproval({type: 'nostrconnect', uri});
  assert.equal(approval.app.name, 'Phone app');
  assert.equal(approval.perms, 'sign_event:1');
  assert.equal((await signer.approve(approval.id, 'good')).ok, true);
  const answer = await app.next(m => m.result === 's3cret');
  assert.equal(answer.author, signer.status().pubkey);
  assert.equal((await app.request('get_public_key')).result, signer.status().pubkey);
  app.close();
});

test('apps that still use NIP-04 for requests are answered in NIP-04', async () => {
  const approval = signer.newApproval({type: 'link'});
  const secret = new URL((await signer.approve(approval.id, 'good')).bunker.replace('bunker://', 'https://')).searchParams.get('secret');
  const app = await client({scheme: 'nip04'});
  assert.equal((await app.request('connect', [signer.status().pubkey, secret])).result, 'ack');
  assert.equal((await app.request('get_public_key')).result, signer.status().pubkey);
  app.close();
});

test('the signer reconnects after the relay drops it', async () => {
  const approval = signer.newApproval({type: 'link'});
  const secret = new URL((await signer.approve(approval.id, 'good')).bunker.replace('bunker://', 'https://')).searchParams.get('secret');
  relay.disconnect();
  await new Promise(r => setTimeout(r, 300));
  await waitOpen();
  const app = await client();
  assert.equal((await app.request('connect', [signer.status().pubkey, secret], 8000)).result, 'ack');
  app.close();
});

test('one key, several names: each can approve, and an old single name is kept', () => {
  signer.configure({names: ['Galetaire', 'belikebill.', 'galetaire']});
  assert.deepEqual(signer.status().names, ['galetaire', 'belikebill']);
  assert.deepEqual(signer.publicInfo().names, ['galetaire', 'belikebill']);
  const approval = signer.newApproval({type: 'link'});
  assert.deepEqual(approval.names, ['galetaire', 'belikebill']);
  assert.throws(() => signer.configure({names: ['not a name']}), /isn’t a Handshake name/);
  signer.configure({names: []});
  assert.throws(() => signer.newApproval({type: 'link'}), /Add a Handshake name/);
  signer.configure({name: 'galetaire'});
  assert.deepEqual(signer.status().names, ['galetaire']);
  // nostr.json from before 0.6.0 had one name
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clau-signer-old-'));
  fs.writeFileSync(path.join(dir, 'nostr.json'), JSON.stringify({secretKey: '', name: 'oldname', relays: [relay.url], connections: {}}));
  const old = createSigner({dataDir: dir, origin: () => '', verifyPasskey: async () => ({ok: false}), log: {error: () => {}}});
  assert.deepEqual(old.status().names, ['oldname']);
  old.stop();
});

test('links and keys are checked', () => {
  assert.throws(() => parseNostrConnect('bunker://abc'), /nostrconnect/);
  assert.throws(() => parseNostrConnect(`nostrconnect://${'a'.repeat(64)}?relay=wss%3A%2F%2Fr.example`), /no secret/);
  assert.throws(() => parseNostrConnect(`nostrconnect://${'a'.repeat(64)}?secret=x`), /no relay/);
  assert.throws(() => signer.setKey({nsec: nostr.npub('a'.repeat(64))}), /Never your npub/);
  assert.throws(() => signer.configure({relays: ['https://not-a-relay']}), /isn't a relay/);
  assert.throws(() => signer.configure({relays: []}), /at least one relay/);
});

test('importing a key replaces the old one and disconnects every app', () => {
  assert.ok(signer.status().connections.length > 0);
  const nsec = nostr.nsec('67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa');
  signer.setKey({nsec});
  assert.equal(signer.status().connections.length, 0);
  assert.equal(signer.exportKey(), nsec);
  assert.equal(signer.status().pubkey, nostr.publicKey(Buffer.from('67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa', 'hex')).toString('hex'));
});

test('connected apps can be renamed, and the label shows in the activity', async () => {
  const approval = signer.newApproval({type: 'link'});
  const secret = new URL((await signer.approve(approval.id, 'good')).bunker.replace('bunker://', 'https://')).searchParams.get('secret');
  const app = await client();
  assert.equal((await app.request('connect', [signer.status().pubkey, secret, '', JSON.stringify({name: 'Some client'})])).result, 'ack');
  signer.renameConnection(app.pk, '  Amethyst   on my phone ');
  let c = signer.status().connections.find(x => x.pubkey === app.pk);
  assert.deepEqual([c.label, c.name], ['Amethyst on my phone', 'Some client']);
  await app.request('get_public_key');
  assert.equal(signer.status().activity[0].app, 'Amethyst on my phone');
  signer.renameConnection(app.pk, '');
  c = signer.status().connections.find(x => x.pubkey === app.pk);
  assert.equal(c.label, undefined);
  assert.throws(() => signer.renameConnection(app.pk, 'x'.repeat(81)), /under 80/);
  assert.throws(() => signer.renameConnection('f'.repeat(64), 'x'), /isn’t connected/);
  app.close();
});

test('an install on the old default relays moves to the new ones; a list of your own stays', () => {
  const {DEFAULT_RELAYS} = require('../lib/signer');
  assert.deepEqual(DEFAULT_RELAYS, ['wss://relay.primal.net', 'wss://nos.lol', 'wss://bitcoiner.social']);
  const open = relays => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clau-relays-'));
    fs.writeFileSync(path.join(dir, 'nostr.json'), JSON.stringify({secretKey: '', names: [], relays, connections: {}}));
    const s = createSigner({dataDir: dir, origin: () => '', verifyPasskey: async () => ({ok: false}), log: {error: () => {}}});
    const result = s.status().relays;
    s.stop();
    return result;
  };
  assert.deepEqual(open(['wss://relay.damus.io', 'wss://relay.nsec.app']), DEFAULT_RELAYS);
  assert.deepEqual(open(['wss://relay.nsec.app', 'wss://my.relay']), ['wss://relay.nsec.app', 'wss://my.relay']);
});

test('with a password: after a restart apps get no answer until it is entered, then work again', async () => {
  const restart = () => {
    signer.stop();
    signer = createSigner({dataDir, origin: () => 'https://id.example', verifyPasskey: async (f, {names}) => ({ok: f === 'good', name: names[0], keyId: 'KEYID'}), log: {error: () => {}}});
    signer.start();
  };
  signer.configure({names: ['galetaire']});
  const approval = signer.newApproval({type: 'link'});
  const secret = new URL((await signer.approve(approval.id, 'good')).bunker.replace('bunker://', 'https://')).searchParams.get('secret');
  const app = await client();
  const {pubkey} = signer.status();
  assert.equal((await app.request('connect', [pubkey, secret])).result, 'ack');
  await signer.setPassword('correct horse battery', {hostname: 'id.example', resolver: 'x'});
  // Still working, and saved encrypted
  assert.equal((await app.request('get_public_key')).result, pubkey);
  const saved = fs.readFileSync(path.join(dataDir, 'nostr.json'), 'utf8');
  assert.ok(!saved.includes(app.pk) && !saved.includes('galetaire'));

  restart();
  assert.deepEqual([signer.identity().sealed, signer.status().relayStatus], [true, []]);
  assert.throws(() => signer.removeConnection(app.pk), /locked/);
  await assert.rejects(app.request('ping'), /no answer|answer/);
  assert.equal(await signer.unlock('not the password'), false);
  assert.equal(await signer.unlock('correct horse battery'), true);
  await waitOpen();
  const signed = JSON.parse((await app.request('sign_event', [JSON.stringify({kind: 1, content: 'back', tags: []})])).result);
  assert.ok(nostr.verifyEvent(signed) && signed.pubkey === pubkey);
  app.close();
});
