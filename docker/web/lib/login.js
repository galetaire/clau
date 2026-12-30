'use strict';

// The setup page's password, on top of the Umbrel login. Only its scrypt hash
// is kept, in DATA/login.json: delete that file to choose a new password.
// Sessions live in memory, so a restart logs everyone out.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const KDF = {N: 2 ** 16, r: 8, p: 1};
const MIN_LENGTH = 8;
const IDLE = 30 * 60 * 1000;
const FREE_TRIES = 5; // wrong passwords before each one has to wait
const MAX_WAIT = 15 * 60 * 1000;

class LoginError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const hash = (password, salt, {N, r, p}) => new Promise((resolve, reject) => {
  // The same password however the device types its accents
  crypto.scrypt(Buffer.from(String(password).normalize('NFKC'), 'utf8'), salt, 32, {N, r, p, maxmem: 256 * 1024 * 1024}, (e, key) => (e ? reject(e) : resolve(key)));
});

// legacy: a Nostr key encrypted by Clau 0.7.0. While there is one, its password
// is the one to enter, and becomes this password:
//   waiting(): is there one; open(password): decrypts it, or false if wrong
function createLogin({dataDir, legacy, idle = IDLE, firstWait = 30 * 1000}) {
  const file = path.join(dataDir, 'login.json');
  const sessions = new Map(); // token -> last use
  let wrong = 0;
  let waitUntil = 0;
  let busy = false;

  // null if there is no password yet. An unreadable file is not "no password"
  function load() {
    let text;
    try {
      text = fs.readFileSync(file, 'utf8');
    } catch (e) {
      if (e.code === 'ENOENT') return null;
      throw new LoginError(409, 'Clau can’t read login.json in its data folder.');
    }
    try {
      const {kdf, salt, hash: saved} = JSON.parse(text);
      if (kdf && salt && Buffer.from(saved, 'base64').length === 32) return {kdf, salt: Buffer.from(salt, 'base64'), hash: Buffer.from(saved, 'base64')};
    } catch (e) {
      // below
    }
    throw new LoginError(409, 'login.json in Clau’s data folder is damaged. Delete it to choose a new password.');
  }

  async function save(password) {
    const salt = crypto.randomBytes(16);
    const result = await hash(password, salt, KDF);
    fs.mkdirSync(dataDir, {recursive: true});
    const tmp = `${file}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify({kdf: KDF, salt: salt.toString('base64'), hash: result.toString('base64')}, null, 2)}\n`, {mode: 0o600});
    fs.renameSync(tmp, file);
  }

  function checkNew(password) {
    if ([...String(password || '')].length < MIN_LENGTH) throw new LoginError(400, `Use at least ${MIN_LENGTH} characters.`);
  }

  function open() {
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, Date.now());
    return token;
  }

  // One password at a time (each takes 64 MB), slower after a few wrong ones
  async function exclusive(work) {
    if (busy) throw new LoginError(429, 'Clau is checking another password. Try again in a moment.');
    busy = true;
    try {
      return await work();
    } finally {
      busy = false;
    }
  }
  async function check(password) {
    const wait = waitUntil - Date.now();
    if (wait > 0) throw new LoginError(429, `Too many wrong passwords. Try again in ${wait > 60000 ? `${Math.ceil(wait / 60000)} minutes` : `${Math.ceil(wait / 1000)} seconds`}.`);
    let ok;
    if (legacy.waiting()) {
      ok = await legacy.open(password).catch(e => {
        throw new LoginError(409, e.message);
      });
      if (ok) await save(password);
    } else {
      const saved = load();
      if (!saved) throw new LoginError(400, 'Choose a password first.');
      ok = crypto.timingSafeEqual(await hash(password, saved.salt, saved.kdf), saved.hash);
    }
    wrong = ok ? 0 : wrong + 1;
    if (wrong >= FREE_TRIES) waitUntil = Date.now() + Math.min(MAX_WAIT, firstWait * 2 ** (wrong - FREE_TRIES));
    if (!ok) throw new LoginError(403, 'Wrong password.');
  }

  function isOpen(token) {
    const used = sessions.get(String(token || ''));
    if (used === undefined) return false;
    if (Date.now() - used > idle) {
      sessions.delete(token);
      return false;
    }
    sessions.set(token, Date.now());
    return true;
  }

  return {
    isOpen,
    status(token) {
      const old = legacy.waiting();
      return {loggedIn: isOpen(token), needsPassword: !old && !load(), encryptedKey: old};
    },
    // The first password; whoever is in the Umbrel session chooses it
    create: password => exclusive(async () => {
      if (legacy.waiting() || load()) throw new LoginError(400, 'Clau already has a password.');
      checkNew(password);
      await save(password);
      return open();
    }),
    login: password => exclusive(async () => {
      await check(password);
      return open();
    }),
    // Logs out everyone else
    change: (current, next) => exclusive(async () => {
      checkNew(next);
      await check(current);
      await save(next);
      sessions.clear();
      return open();
    }),
    logout: token => sessions.delete(String(token || '')),
  };
}

module.exports = {createLogin};
