'use strict';

// Opens a nostr.json that Clau 0.7.0 encrypted with a password (scrypt and
// AES-256-GCM). Later versions don't encrypt it: the first login decrypts it.
const crypto = require('crypto');

// Its content, or null if the password is wrong or the file was changed
async function open(sealed, password) {
  const {kdf} = sealed || {};
  const damaged = new Error('The Nostr key’s file is damaged.');
  if (!kdf || sealed.v !== 1 || ![kdf.N, kdf.r, kdf.p].every(Number.isSafeInteger) || kdf.N > 2 ** 18 || kdf.r > 8 || kdf.p > 2) throw damaged;
  const key = await new Promise((resolve, reject) => {
    crypto.scrypt(Buffer.from(String(password).normalize('NFKC'), 'utf8'), Buffer.from(kdf.salt, 'base64'), 32,
      {N: kdf.N, r: kdf.r, p: kdf.p, maxmem: 300 * 1024 * 1024}, (e, result) => (e ? reject(damaged) : resolve(result)));
  });
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.iv, 'base64'), {authTagLength: 16});
    decipher.setAAD(Buffer.from(JSON.stringify(['clau-vault', 1, kdf.N, kdf.r, kdf.p, kdf.salt])));
    decipher.setAuthTag(Buffer.from(sealed.tag, 'base64'));
    return JSON.parse(Buffer.concat([decipher.update(Buffer.from(sealed.data, 'base64')), decipher.final()]).toString('utf8'));
  } catch (e) {
    return null;
  }
}

module.exports = {open};
