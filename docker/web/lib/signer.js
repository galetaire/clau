'use strict';

// Clau's Nostr remote signer (NIP-46, "bunker"). Nostr apps send it requests
// over relays; it answers with the key it keeps for your Handshake name. Each
// new app is approved with your passkey, on Clau's HTTPS sign-in pages:
// - a bunker:// link, made after you approve with your passkey (single use);
// - a nostrconnect:// link from the app, pasted into Clau and approved;
// - or an app connecting with an unknown link gets an auth_url to Clau's
//   approval page (for apps that support it).
// Once approved, an app may use every method until you remove it (or it logs out).
//
// The key is the one secret Clau keeps: DATA/nostr.json, readable by Clau only.
// With a password (lib/vault.js) the file is encrypted, with the names, the apps
// and the settings passkeys are checked against. Clau then starts locked, and
// signs nothing until the password is entered.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const nostr = require('./nostr');
const vault = require('./vault');
const {RelayPool} = require('./relays');

const DEFAULT_RELAYS = ['wss://relay.primal.net', 'wss://nos.lol', 'wss://bitcoiner.social'];
// The defaults before 0.6.3: an install still using exactly these moves to the new ones
const OLD_DEFAULT_RELAYS = ['wss://relay.nsec.app', 'wss://relay.damus.io'];
const sameRelays = (a, b) => Array.isArray(a) && a.length === b.length && b.every(r => a.includes(r));
const KIND = 24133;
const APPROVAL_TTL = 10 * 60 * 1000;
const LINK_TTL = 10 * 60 * 1000;
const MAX_PENDING = 20;
const MAX_RELAYS = 8;
const MAX_CONNECTIONS = 50;
const MAX_NAMES = 20;
const EVENT_WINDOW = 10 * 60; // seconds: requests older or newer than this are ignored
const RELAY_RE = /^wss?:\/\/[^\s,"\\]{1,200}$/i;
const HEX64 = /^[0-9a-f]{64}$/;

const newId = (bytes = 16) => crypto.randomBytes(bytes).toString('hex');
const now = () => Math.floor(Date.now() / 1000);
const short = hex => `${hex.slice(0, 8)}…${hex.slice(-4)}`;

function cleanRelays(list) {
  const relays = [...new Set((list || []).map(r => String(r).trim().replace(/\/+$/, '')).filter(Boolean))];
  for (const r of relays) if (!RELAY_RE.test(r)) throw new Error(`"${r.slice(0, 60)}" isn't a relay address (wss://…).`);
  return relays.slice(0, MAX_RELAYS);
}

// What an app tells about itself (display only: it's unauthenticated)
function cleanMeta(meta = {}) {
  const text = (value, max) => (typeof value === 'string' ? value.trim().slice(0, max) : '');
  const url = text(meta.url, 300);
  const image = text(meta.image, 500);
  return {name: text(meta.name, 80), url: /^https?:\/\//i.test(url) ? url : '', image: /^https:\/\//i.test(image) ? image : ''};
}

// nostrconnect://<client pubkey>?relay=…&secret=…&perms=…&name=…&url=…&image=…
function parseNostrConnect(uri) {
  const match = /^nostrconnect:\/\/([0-9a-f]{64})\?(.*)$/i.exec(String(uri || '').trim());
  if (!match) throw new Error('That isn’t a nostrconnect:// link. Copy it again from the app.');
  const params = new URLSearchParams(match[2]);
  const secret = params.get('secret') || '';
  if (!secret || secret.length > 200) throw new Error('The link has no secret, so Clau can’t answer it safely. Use a bunker:// link instead.');
  const relays = cleanRelays(params.getAll('relay'));
  if (!relays.length) throw new Error('The link names no relay to answer on.');
  return {
    client: match[1].toLowerCase(), secret, relays, perms: (params.get('perms') || '').slice(0, 500),
    meta: cleanMeta({name: params.get('name'), url: params.get('url'), image: params.get('image')}),
  };
}

// dataDir: where nostr.json lives
// origin(): Clau's public origin ('' until its hostname is set), for approval links
// verifyPasskey(fragment, {challenge, names}): a version 1 sign-in at that origin,
//   as one of the key's names
function createSigner({dataDir, origin, verifyPasskey, log = console}) {
  const file = path.join(dataDir, 'nostr.json');
  let lock = null; // {key, kdf} once there is a password and it was entered
  let sealed = null; // the encrypted file, while it waits for the password
  let store = load();
  const approvals = new Map(); // id -> pending approval
  const links = new Map(); // bunker secret -> {expires, approvedWith}
  const seen = new Set(); // request event ids already handled
  const activity = []; // recent requests, newest first

  // names: the Handshake names that show this key (each with its own _nostr
  // record); approving an app takes the passkey of any of them. Before 0.6.0
  // there was one name, in `name`.
  function load() {
    const empty = {secretKey: '', names: [], relays: DEFAULT_RELAYS, connections: {}};
    try {
      const {name, ...data} = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (data.sealed) {
        sealed = data;
        return empty;
      }
      const names = Array.isArray(data.names) ? data.names : name ? [name] : [];
      const relays = sameRelays(data.relays, OLD_DEFAULT_RELAYS) ? DEFAULT_RELAYS : data.relays;
      return {...empty, ...data, names, ...(relays ? {relays} : {})};
    } catch (e) {
      return empty;
    }
  }

  // Anything that would write while the file is locked would lose what's in it
  function requireOpen() {
    if (sealed) throw new Error('Your Nostr key is locked. Enter its password first.');
  }

  function save() {
    requireOpen();
    fs.mkdirSync(dataDir, {recursive: true});
    const tmp = `${file}.tmp`;
    // The npub stays readable, only to show which key is locked
    const content = lock ? {npub: nostr.npub(pubkey()), sealed: vault.seal(store, lock)} : store;
    fs.writeFileSync(tmp, JSON.stringify(content, null, 2) + '\n', {mode: 0o600});
    fs.renameSync(tmp, file);
    try {
      fs.chmodSync(file, 0o600);
    } catch (e) {
      // not supported here (Windows)
    }
  }

  const secret = () => Buffer.from(store.secretKey, 'hex');
  const pubkey = () => (store.secretKey ? nostr.publicKey(secret()).toString('hex') : '');

  // ---------- relays ----------

  const pool = new RelayPool({
    filter: () => (store.secretKey ? {kinds: [KIND], '#p': [pubkey()], since: now() - 60} : null),
    signAuth: template => (store.secretKey ? nostr.finalizeEvent(template, secret()) : null),
  });
  pool.on('event', (event, url) => handle(event, url).catch(e => log.error('[nostr]', e)));

  function relayUrls() {
    if (!store.secretKey) return [];
    const urls = new Set(store.relays);
    for (const c of Object.values(store.connections)) for (const r of c.relays || []) urls.add(r);
    return [...urls];
  }
  const syncRelays = () => pool.set(relayUrls());

  // ---------- answering ----------

  function send(client, payload, {scheme = 'nip44', relays} = {}) {
    const text = JSON.stringify(payload);
    const content = scheme === 'nip04'
      ? nostr.nip04Encrypt(secret(), client, text)
      : nostr.nip44Encrypt(text, nostr.conversationKey(secret(), client));
    const event = nostr.finalizeEvent({kind: KIND, content, tags: [['p', client]]}, secret());
    pool.publish(event, relays && relays.length ? [...new Set([...relays, ...store.relays])].filter(r => pool.relays.has(r)) : undefined);
  }

  function note(client, method, detail = '') {
    const c = store.connections[client];
    activity.unshift({at: new Date().toISOString(), app: c ? c.label || c.name || short(client) : short(client), method, detail});
    activity.length = Math.min(activity.length, 50);
  }

  async function handle(event, url) {
    if (!store.secretKey || event.kind !== KIND || seen.has(event.id)) return;
    if (Math.abs(now() - event.created_at) > EVENT_WINDOW) return;
    if (!(event.tags || []).some(t => t[0] === 'p' && t[1] === pubkey())) return;
    if (!nostr.verifyEvent(event)) return;
    seen.add(event.id);
    if (seen.size > 2000) seen.delete(seen.values().next().value);

    const client = event.pubkey;
    const scheme = String(event.content).includes('?iv=') ? 'nip04' : 'nip44';
    let request;
    try {
      const text = scheme === 'nip04'
        ? nostr.nip04Decrypt(secret(), client, event.content)
        : nostr.nip44Decrypt(event.content, nostr.conversationKey(secret(), client));
      request = JSON.parse(text);
    } catch (e) {
      return; // not for us, or garbled: nothing to answer
    }
    if (!request || typeof request.id !== 'string' || typeof request.method !== 'string') return;
    const params = Array.isArray(request.params) ? request.params.map(p => (typeof p === 'string' ? p : JSON.stringify(p))) : [];
    const reply = (result, error) => send(client, error ? {id: request.id, result: result ?? '', error} : {id: request.id, result}, {scheme, relays: [url]});

    try {
      if (request.method === 'connect') return connect(client, request.id, params, {scheme, url}, reply);
      if (request.method === 'ping') return reply('pong');
      const connection = store.connections[client];
      if (!connection) return reply('', 'This app isn’t connected to Clau. Connect it again with a new link.');
      connection.lastUsed = new Date().toISOString();
      connection.requests = (connection.requests || 0) + 1;
      const result = await call(client, request.method, params);
      save();
      return reply(result);
    } catch (e) {
      return reply('', e.message);
    }
  }

  // An approved app's request; returns the result string
  async function call(client, method, params) {
    switch (method) {
      case 'get_public_key':
        note(client, method);
        return pubkey();
      case 'sign_event': {
        let template;
        try {
          template = JSON.parse(params[0]);
        } catch (e) {
          throw new Error('sign_event needs an event as JSON');
        }
        const problem = nostr.checkTemplate(template);
        if (problem) throw new Error(`Can’t sign this event: ${problem}.`);
        const event = nostr.finalizeEvent({kind: template.kind, content: template.content, tags: template.tags, created_at: template.created_at ?? now()}, secret());
        note(client, method, `kind ${event.kind}`);
        return JSON.stringify(event);
      }
      case 'nip04_encrypt':
      case 'nip04_decrypt':
      case 'nip44_encrypt':
      case 'nip44_decrypt': {
        const [other, text] = params;
        if (!HEX64.test(other || '') || typeof text !== 'string') throw new Error(`${method} needs a hex public key and a text`);
        note(client, method);
        if (method === 'nip04_encrypt') return nostr.nip04Encrypt(secret(), other, text);
        if (method === 'nip04_decrypt') return nostr.nip04Decrypt(secret(), other, text);
        const key = nostr.conversationKey(secret(), other);
        return method === 'nip44_encrypt' ? nostr.nip44Encrypt(text, key) : nostr.nip44Decrypt(text, key);
      }
      case 'switch_relays':
        return JSON.stringify(store.relays);
      case 'logout':
        note(client, method);
        delete store.connections[client];
        setImmediate(syncRelays);
        return 'ack';
      default:
        throw new Error(`Clau doesn’t support ${method}.`);
    }
  }

  function connect(client, requestId, params, {scheme, url}, reply) {
    const [remote, linkSecret, perms, metaText] = params;
    if (remote && remote.toLowerCase() !== pubkey()) return reply('', 'This connection is for another signer.');
    if (store.connections[client]) return reply('ack');
    let meta = {};
    try {
      meta = cleanMeta(JSON.parse(metaText || '{}'));
    } catch (e) {
      meta = {};
    }
    // A bunker:// link you made after approving with your passkey: connect now
    const link = linkSecret && links.get(linkSecret);
    if (link && link.expires > Date.now()) {
      links.delete(linkSecret);
      addConnection(client, {...meta, relays: [url], how: 'a bunker link', approvedWith: link.approvedWith});
      return reply('ack');
    }
    // Otherwise, ask for approval (apps that support auth_url open it)
    if (!origin()) return reply('', 'Clau’s sign-in address isn’t set yet.');
    const approval = addApproval({type: 'connect', client, requestId, scheme, relays: [url], perms: String(perms || '').slice(0, 500), meta});
    return reply('auth_url', `${origin()}/#/nostr/approve?id=${approval.id}`);
  }

  function addConnection(client, {name, url, image, relays, how, approvedWith}) {
    if (Object.keys(store.connections).length >= MAX_CONNECTIONS) throw new Error('Too many connected apps: remove some in Clau’s setup page.');
    store.connections[client] = {
      name: name || '', url: url || '', image: image || '', relays: cleanRelays(relays),
      how, approvedWith: approvedWith || '', createdAt: new Date().toISOString(), lastUsed: '', requests: 0,
    };
    save();
    note(client, 'connect', how);
    syncRelays();
  }

  // ---------- approvals (on Clau's public pages, with a passkey) ----------

  function addApproval(fields) {
    const t = Date.now();
    for (const [id, a] of approvals) if (a.expires < t) approvals.delete(id);
    // Full: drop the oldest, so nobody can block approvals by filling the list
    while (approvals.size >= MAX_PENDING) approvals.delete(approvals.keys().next().value);
    const approval = {id: newId(), challenge: newId(24), expires: t + APPROVAL_TTL, ...fields};
    approvals.set(approval.id, approval);
    return approval;
  }

  function requireReady() {
    if (sealed) throw new Error('Clau’s Nostr key is locked, as after every restart. Unlock it with its password from Clau’s setup page.');
    if (!store.secretKey) throw new Error('Clau has no Nostr key yet. Add one in Clau’s setup page.');
    if (!store.names.length) throw new Error('Add a Handshake name for your Nostr key in Clau’s setup page.');
    if (!origin()) throw new Error('Set Clau’s sign-in address first.');
  }

  // What the public approval page shows
  function approvalView(id) {
    const a = approvals.get(String(id || ''));
    if (!a || a.expires < Date.now()) throw new Error('This approval has expired. Start again from the app or from Clau.');
    return {
      id: a.id, type: a.type, challenge: a.challenge, expires: a.expires, names: store.names, name: store.names[0], npub: nostr.npub(pubkey()),
      app: a.client ? {...(a.meta || {}), pubkey: a.client} : null, perms: a.perms || '', relays: a.relays || [],
    };
  }

  // The 32-byte key in an nsec or hex, or an error to show
  function parseKey(nsec) {
    const text = String(nsec || '').trim();
    const hex = /^nsec1/i.test(text) ? nostr.bech32Decode('nsec', text) : /^[0-9a-f]{64}$/i.test(text) ? text.toLowerCase() : null;
    if (!hex) throw new Error('Enter your nsec (nsec1…) or the secret key in hex. Never your npub.');
    const key = Buffer.from(hex, 'hex');
    nostr.publicKey(key); // throws on an invalid key
    return key;
  }

  // A clean, unique list of Handshake names
  function cleanNames(names) {
    const list = [];
    for (const raw of Array.isArray(names) ? names : String(names).split(/[\s,]+/)) {
      const clean = String(raw).trim().toLowerCase().replace(/\.$/, '');
      if (!clean) continue;
      if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(clean)) throw new Error(`"${clean.slice(0, 60)}" isn’t a Handshake name, like galetaire.`);
      if (!list.includes(clean)) list.push(clean);
    }
    if (list.length > MAX_NAMES) throw new Error(`Up to ${MAX_NAMES} names for one key.`);
    return list;
  }

  return {
    cleanNames,
    // The npub an nsec belongs to, to show before replacing the key with it
    npubOf: nsec => nostr.npub(nostr.publicKey(parseKey(nsec)).toString('hex')),
    // What decides whether the key is protected, without the relays' state
    identity: () => ({
      hasKey: !!(store.secretKey || sealed), sealed: !!sealed, encrypted: !!(sealed || lock), names: [...store.names],
      // The sign-in address and resolver confirmed with the key, if encrypted
      trust: lock && store.trust ? {...store.trust} : null,
    }),

    // Encrypt with a (new) password. trust: {hostname, resolver} as they are now
    async setPassword(password, trust) {
      requireOpen();
      if (!store.secretKey) throw new Error('There is no Nostr key to protect.');
      const next = await vault.createLock(password);
      requireOpen();
      if (!store.secretKey) throw new Error('There is no Nostr key to protect.');
      lock = next;
      store.trust = store.trust || {...trust};
      save();
    },
    checkPassword: async password => !!lock && vault.matches(password, lock),
    // true, or false if it's the wrong password
    async unlock(password) {
      if (!sealed) return true;
      const opened = await vault.open(sealed.sealed, password);
      if (!opened) return false;
      if (sealed) {
        ({lock, value: store} = opened);
        sealed = null;
        syncRelays();
      }
      return true;
    },
    setTrust(trust) {
      requireOpen();
      if (!lock) return;
      store.trust = {...trust};
      save();
    },

    start() {
      syncRelays();
    },
    stop() {
      pool.close();
    },

    status() {
      const pk = pubkey();
      return {
        hasKey: !!pk || !!sealed, sealed: !!sealed, encrypted: !!(sealed || lock),
        pubkey: pk, npub: pk ? nostr.npub(pk) : (sealed && String(sealed.npub || '')) || '', names: store.names, name: store.names[0] || '', relays: store.relays,
        relayStatus: pool.status(),
        connections: Object.entries(store.connections).map(([client, c]) => ({pubkey: client, ...c})),
        activity,
        defaultRelays: DEFAULT_RELAYS,
      };
    },
    publicInfo() {
      const pk = pubkey();
      return {enabled: !!(pk && store.names.length), sealed: !!sealed, names: store.names, name: store.names[0] || '', npub: pk ? nostr.npub(pk) : ''};
    },

    setKey({generate, nsec}) {
      requireOpen();
      let key;
      if (generate) {
        // Almost every 32 random bytes are a valid key; nostr.publicKey checks
        for (;;) {
          key = crypto.randomBytes(32);
          try {
            nostr.publicKey(key);
            break;
          } catch (e) {
            // out of range: draw again
          }
        }
      } else {
        key = parseKey(nsec);
      }
      // Apps were approved for the old key. A first key starts with no names:
      // nobody can have added theirs beforehand
      store = {...store, secretKey: key.toString('hex'), names: store.secretKey ? store.names : [], connections: {}};
      approvals.clear();
      links.clear();
      save();
      syncRelays();
      pool.resubscribe();
    },
    removeKey() {
      requireOpen();
      lock = null; // nothing left to encrypt
      const {trust, ...rest} = store;
      store = {...rest, secretKey: '', names: [], connections: {}};
      approvals.clear();
      links.clear();
      save();
      syncRelays();
    },
    exportKey() {
      return store.secretKey ? nostr.nsec(store.secretKey) : '';
    },
    // names: the whole list (or name: just one, as before 0.6.0)
    configure({name, names, relays}) {
      requireOpen();
      if (names === undefined && name !== undefined) names = name ? [name] : [];
      if (names !== undefined) store.names = cleanNames(names);
      if (relays !== undefined) {
        const list = cleanRelays(Array.isArray(relays) ? relays : String(relays).split(/[\s,]+/));
        if (!list.length) throw new Error('Keep at least one relay.');
        store.relays = list;
      }
      save();
      syncRelays();
    },
    // Your own name for an app (label), shown instead of the one it sent;
    // an empty label goes back to the app's own name
    renameConnection(client, label) {
      requireOpen();
      const c = store.connections[String(client)];
      if (!c) throw new Error('That app isn’t connected any more.');
      const clean = String(label ?? '').replace(/\s+/g, ' ').trim();
      if ([...clean].length > 80) throw new Error('Keep the name under 80 characters.');
      if (clean) c.label = clean;
      else delete c.label;
      save();
    },
    removeConnection(client) {
      requireOpen();
      delete store.connections[String(client)];
      save();
      syncRelays();
    },

    // Public pages: start an approval, show it, approve or deny it
    newApproval({type, uri}) {
      requireReady();
      if (type === 'link') return approvalView(addApproval({type: 'link'}).id);
      if (type === 'nostrconnect') {
        const request = parseNostrConnect(uri);
        return approvalView(addApproval({type: 'nostrconnect', client: request.client, secret: request.secret, relays: request.relays, perms: request.perms, meta: request.meta}).id);
      }
      throw new Error('Unknown kind of approval.');
    },
    approvalView,
    async approve(id, fragment) {
      requireReady();
      const a = approvals.get(String(id || ''));
      if (!a || a.expires < Date.now()) throw new Error('This approval has expired. Start again from the app or from Clau.');
      const result = await verifyPasskey(String(fragment || ''), {challenge: a.challenge, names: store.names});
      if (!result.ok) return {ok: false, reason: result.reason};
      approvals.delete(a.id);
      const approvedWith = result.keyId || '';
      if (a.type === 'link') {
        const linkSecret = newId();
        links.set(linkSecret, {expires: Date.now() + LINK_TTL, approvedWith});
        const query = store.relays.map(r => `relay=${encodeURIComponent(r)}`).join('&');
        return {ok: true, type: a.type, bunker: `bunker://${pubkey()}?${query}&secret=${linkSecret}`, expiresIn: LINK_TTL / 1000};
      }
      addConnection(a.client, {...a.meta, relays: a.relays, how: a.type === 'nostrconnect' ? 'the app’s nostrconnect link' : 'an approval link', approvedWith});
      if (a.type === 'nostrconnect') send(a.client, {id: newId(8), result: a.secret}, {relays: a.relays});
      else send(a.client, {id: a.requestId, result: 'ack'}, {scheme: a.scheme, relays: a.relays});
      return {ok: true, type: a.type, app: a.meta || {}};
    },
    deny(id) {
      const a = approvals.get(String(id || ''));
      if (!a) return;
      approvals.delete(a.id);
      if (a.type === 'connect') send(a.client, {id: a.requestId, result: '', error: 'Refused in Clau.'}, {scheme: a.scheme, relays: a.relays});
    },
  };
}

module.exports = {createSigner, parseNostrConnect, DEFAULT_RELAYS};
