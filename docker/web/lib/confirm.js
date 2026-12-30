'use strict';

// Actions that wait for proof that it's you: a passkey, or the Nostr key's
// password. The setup page (plain HTTP, behind the Umbrel login) asks for one;
// it is confirmed on Clau's HTTPS pages, at #/confirm?id=…, and only then runs.
// The setup page learns whether it went through, never what it returned (the
// nsec is shown on the HTTPS page only).
const crypto = require('crypto');
const vault = require('./vault');

const TTL = 10 * 60 * 1000;
const MAX = 20;
const FREE_TRIES = 5; // wrong passwords before each one has to wait
const MAX_WAIT = 15 * 60 * 1000;

// verifyPasskey(fragment, {challenge, names}): a version 1 sign-in as one of names
function createConfirmations({verifyPasskey, ttl = TTL, firstWait = 30 * 1000}) {
  const items = new Map(); // id -> {state, title, text, button, proofs, signers, run, challenge, expires, …}
  const expired = () => new Error('This request has expired. Start again from Clau’s setup page.');
  let wrong = 0;
  let waitUntil = 0;
  let checking = false;

  function pending(id) {
    const item = items.get(String(id || ''));
    if (!item || item.state !== 'pending' || item.expires < Date.now()) throw expired();
    return item;
  }

  // One password at a time (each check takes 128 MB), slower after a few wrong ones
  async function tryPassword(check, password) {
    const wait = waitUntil - Date.now();
    if (wait > 0) throw new Error(`Too many wrong passwords. Try again in ${wait > 60000 ? `${Math.ceil(wait / 60000)} minutes` : `${Math.ceil(wait / 1000)} seconds`}.`);
    if (checking) throw new Error('Clau is checking another password. Try again in a moment.');
    checking = true;
    try {
      const ok = await check(password);
      wrong = ok ? 0 : wrong + 1;
      if (wrong >= FREE_TRIES) waitUntil = Date.now() + Math.min(MAX_WAIT, firstWait * 2 ** (wrong - FREE_TRIES));
      return ok;
    } finally {
      checking = false;
    }
  }

  return {
    // proofs(): what counts as proof, any one of 'passkey', 'password' or 'none'
    //   (nothing to protect yet); [] refuses. It and signers(), the names whose
    //   passkey counts, are asked again when confirming, so a request made
    //   earlier gets no easier check later.
    // checkPassword(password): right or not
    // newPassword: also asks for a new one, handed to run(newPassword)
    // onlyThere: can't be confirmed from the setup page (see confirm)
    // run(): does the action, with its own checks; what it returns goes to the
    //   confirming page.
    create({title, text, button, proofs, signers, checkPassword, newPassword = false, onlyThere = false, run}) {
      const now = Date.now();
      for (const [id, item] of items) if (item.expires < now) items.delete(id);
      while (items.size >= MAX) items.delete(items.keys().next().value);
      const id = crypto.randomBytes(16).toString('hex');
      items.set(id, {
        state: 'pending', title, text, button, proofs, signers, checkPassword, newPassword, onlyThere, run,
        challenge: crypto.randomBytes(24).toString('hex'), expires: now + ttl,
      });
      return id;
    },

    view(id) {
      const item = pending(id);
      return {
        id: String(id), title: item.title, text: item.text, button: item.button, names: item.signers(), challenge: item.challenge,
        proofs: item.proofs(), newPassword: item.newPassword,
      };
    },

    // here: from the setup page, where only the password works
    async confirm(id, {response, password, newPassword} = {}, {here = false} = {}) {
      const item = pending(id);
      if (here && item.onlyThere) throw new Error('This can only be done on Clau’s sign-in page.');
      const proof = password ? 'password' : response ? 'passkey' : 'none';
      const allowed = () => item.proofs().includes(proof) && !(here && proof !== 'password');
      const refused = {ok: false, reason: 'Clau can’t accept that here.'};
      if (!allowed()) return refused;
      const weak = item.newPassword ? vault.weakness(newPassword) : '';
      if (weak) return {ok: false, reason: weak};
      let name = '';
      if (proof === 'password') {
        if (!(await tryPassword(item.checkPassword, String(password)))) return {ok: false, reason: 'Wrong password.'};
      } else if (proof === 'passkey') {
        const result = await verifyPasskey(String(response), {challenge: item.challenge, names: item.signers()});
        if (!result.ok) return {ok: false, reason: result.reason};
        name = result.name;
      }
      // Once only, also when two answers arrive together; and what counts as
      // proof may have changed while it was being checked
      if (item.state !== 'pending') throw expired();
      if (proof === 'passkey' && !item.signers().includes(name)) return {ok: false, reason: `${name} can’t confirm this any more.`};
      if (!allowed()) return refused;
      item.state = 'running';
      try {
        const output = await item.run(newPassword);
        item.state = 'done';
        return {ok: true, ...output};
      } catch (e) {
        item.state = 'failed';
        item.error = e.message;
        throw e;
      } finally {
        item.run = null; // may hold a key
      }
    },

    deny(id) {
      const item = items.get(String(id || ''));
      if (item && item.state === 'pending') Object.assign(item, {state: 'denied', run: null});
    },

    // For the setup page: pending, running, done, denied, failed or expired
    status(id) {
      const item = items.get(String(id || ''));
      if (!item || (item.state === 'pending' && item.expires < Date.now())) return {state: 'expired'};
      return {state: item.state, ...(item.error ? {error: item.error} : {})};
    },
  };
}

module.exports = {createConfirmations};
