'use strict';

// The setup page's password, on top of the Umbrel login. It's also what
// encrypts the Nostr signer's file (lib/vault.js), so there is no hash to
// reset and no way back in without it: the password is right if it opens the
// file. Sessions live in memory, so a restart logs everyone out.
//
// DATA/login.json, a scrypt hash, is Clau 0.8.0's. It's only used while a Nostr
// key isn't encrypted yet: the setup page first asks to save its nsec.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const vault = require('./vault');

const KDF = {N: 2 ** 16, r: 8, p: 1};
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

// signer: isEncrypted(), isLocked(), hasKey(), problem(), and
// checkPassword(password), which also unlocks it, and encrypt(password)
function createLogin({dataDir, signer, idle = IDLE, firstWait = 30 * 1000}) {
  const file = path.join(dataDir, 'login.json');
  const sessions = new Map(); // token -> last use
  let wrong = 0;
  let waitUntil = 0;
  let busy = false;
  let weak = false; // the password that logged in is too short to encrypt with

  // null if there is no login.json. An unreadable one is not "no password"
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
    throw new LoginError(409, 'login.json in Clau’s data folder is damaged.');
  }

  async function saveHash(password) {
    const salt = crypto.randomBytes(16);
    const result = await hash(password, salt, KDF);
    fs.mkdirSync(dataDir, {recursive: true});
    const tmp = `${file}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify({kdf: KDF, salt: salt.toString('base64'), hash: result.toString('base64')}, null, 2)}\n`, {mode: 0o600});
    fs.renameSync(tmp, file);
  }

  // From here on, only this password opens the signer's file
  async function encrypt(password) {
    await signer.encrypt(password);
    // The hash would be an easier way to guess the password
    fs.rmSync(file, {force: true});
    weak = false;
  }

  function checkNew(password) {
    const problem = vault.weakness(password);
    if (problem) throw new LoginError(400, problem);
  }
  function checkFile() {
    if (signer.problem()) throw new LoginError(409, signer.problem());
  }

  function open() {
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, Date.now());
    return token;
  }

  // One password at a time (each takes up to 128 MB), slower after a few wrong ones
  async function exclusive(work) {
    if (busy) throw new LoginError(429, 'Clau is checking another password. Try again in a moment.');
    busy = true;
    try {
      checkFile();
      return await work();
    } finally {
      busy = false;
    }
  }
  async function check(password) {
    const wait = waitUntil - Date.now();
    if (wait > 0) throw new LoginError(429, `Too many wrong passwords. Try again in ${wait > 60000 ? `${Math.ceil(wait / 60000)} minutes` : `${Math.ceil(wait / 1000)} seconds`}.`);
    let ok;
    if (signer.isEncrypted()) {
      ok = await signer.checkPassword(password).catch(e => {
        throw new LoginError(409, e.message);
      });
      // Left behind if Clau stopped right after encrypting
      if (ok) fs.rmSync(file, {force: true});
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
    // unprotected: logged in, but the file isn't encrypted yet (see change)
    status(token) {
      checkFile();
      const loggedIn = isOpen(token);
      return {
        loggedIn,
        needsPassword: !signer.isEncrypted() && !load(),
        locked: signer.isLocked(),
        unprotected: loggedIn && !signer.isEncrypted() ? {hasKey: signer.hasKey(), weak} : null,
      };
    },
    // The first password; whoever is in the Umbrel session chooses it
    create: password => exclusive(async () => {
      if (signer.isEncrypted() || load()) throw new LoginError(400, 'Clau already has a password.');
      checkNew(password);
      if (signer.hasKey()) await saveHash(password); // encrypted once the nsec is saved
      else await encrypt(password);
      return open();
    }),
    login: password => exclusive(async () => {
      await check(password);
      if (!signer.isEncrypted()) {
        weak = !!vault.weakness(password);
        if (!weak && !signer.hasKey()) await encrypt(password);
      }
      return open();
    }),
    // Logs out everyone else. Also what encrypts a key for the first time,
    // with the same password (next = current) or a longer one
    change: (current, next) => exclusive(async () => {
      checkNew(next);
      await check(current);
      await encrypt(next);
      sessions.clear();
      return open();
    }),
    logout: token => sessions.delete(String(token || '')),
  };
}

module.exports = {createLogin};
