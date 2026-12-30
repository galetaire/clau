'use strict';

// Encrypts what the Nostr signer keeps, with a key derived from a password:
// scrypt (128 MB, so guessing is slow and costly) and AES-256-GCM, which also
// detects any change to the file. Node's own cryptography.
const crypto = require('crypto');

const KDF = {N: 2 ** 17, r: 8, p: 1};
const MIN_LENGTH = 12;

// The same password however the device types its accents
const bytes = password => Buffer.from(String(password).normalize('NFKC'), 'utf8');

function derive(password, {salt, N, r, p}) {
  // Values come from the file: don't let an edited one exhaust the memory
  if (![N, r, p].every(Number.isSafeInteger) || N < 2 || N > 2 ** 18 || r < 1 || r > 8 || p < 1 || p > 2) return Promise.reject(new Error('The key’s file is damaged.'));
  return new Promise((resolve, reject) => {
    crypto.scrypt(bytes(password), Buffer.from(salt, 'base64'), 32, {N, r, p, maxmem: 300 * 1024 * 1024}, (e, key) => (e ? reject(e) : resolve(key)));
  });
}

// What to show if a new password won't do, or ''
function weakness(password) {
  const text = String(password || '');
  if ([...text].length < MIN_LENGTH) return `Use at least ${MIN_LENGTH} characters: four or five random words work well.`;
  if (new Set(text).size < 5) return 'That password is too easy to guess.';
  return '';
}

// A new lock for a password: {key, kdf}
async function createLock(password) {
  const problem = weakness(password);
  if (problem) throw new Error(problem);
  const kdf = {...KDF, salt: crypto.randomBytes(16).toString('base64')};
  return {key: await derive(password, kdf), kdf};
}

const header = kdf => Buffer.from(JSON.stringify(['clau-vault', 1, kdf.N, kdf.r, kdf.p, kdf.salt]));

function seal(value, {key, kdf}) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(header(kdf));
  const data = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return {v: 1, kdf, iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64')};
}

// {value, lock}, or null if the password is wrong or the file was changed
async function open(sealed, password) {
  if (!sealed || sealed.v !== 1 || !sealed.kdf) throw new Error('The key’s file is damaged.');
  const lock = {key: await derive(password, sealed.kdf), kdf: sealed.kdf};
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', lock.key, Buffer.from(sealed.iv, 'base64'), {authTagLength: 16});
    decipher.setAAD(header(sealed.kdf));
    decipher.setAuthTag(Buffer.from(sealed.tag, 'base64'));
    const text = Buffer.concat([decipher.update(Buffer.from(sealed.data, 'base64')), decipher.final()]).toString('utf8');
    return {value: JSON.parse(text), lock};
  } catch (e) {
    return null;
  }
}

const matches = async (password, lock) => crypto.timingSafeEqual(await derive(password, lock.kdf), lock.key);

module.exports = {createLock, seal, open, matches, weakness, MIN_LENGTH};
