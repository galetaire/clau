'use strict';

// Actions that wait for a passkey. The setup page (plain HTTP, behind the
// Umbrel login) asks for one; it is confirmed on Clau's HTTPS pages, at
// #/confirm?id=…, and only then runs. The setup page learns whether it went
// through, never what it returned (the nsec is shown on the HTTPS page only).
const crypto = require('crypto');

const TTL = 10 * 60 * 1000;
const MAX = 20;

// verify(fragment, {challenge, names}): a version 1 sign-in as one of names
function createConfirmations({verify, ttl = TTL}) {
  const items = new Map(); // id -> {state, title, text, button, signers, run, challenge, expires}
  const expired = () => new Error('This request has expired. Start again from Clau’s setup page.');

  function pending(id) {
    const item = items.get(String(id || ''));
    if (!item || item.state !== 'pending' || item.expires < Date.now()) throw expired();
    return item;
  }

  return {
    // signers(): the names whose passkey counts, asked again when confirming, so
    // a request made before the key was protected gets no easier check later.
    // run(): does the action, with its own checks; what it returns goes to the
    // confirming page.
    create({title, text, button, signers, run}) {
      const now = Date.now();
      for (const [id, item] of items) if (item.expires < now) items.delete(id);
      while (items.size >= MAX) items.delete(items.keys().next().value);
      const id = crypto.randomBytes(16).toString('hex');
      items.set(id, {state: 'pending', title, text, button, signers, run, challenge: crypto.randomBytes(24).toString('hex'), expires: now + ttl});
      return id;
    },

    view(id) {
      const item = pending(id);
      return {id: String(id), title: item.title, text: item.text, button: item.button, names: item.signers(), challenge: item.challenge};
    },

    async confirm(id, fragment) {
      const item = pending(id);
      const result = await verify(String(fragment || ''), {challenge: item.challenge, names: item.signers()});
      if (!result.ok) return {ok: false, reason: result.reason};
      // Once only, also when two answers arrive together; and the names may
      // have changed while the passkey was being checked
      if (item.state !== 'pending') throw expired();
      if (!item.signers().includes(result.name)) return {ok: false, reason: `${result.name} can’t confirm this any more.`};
      item.state = 'running';
      try {
        const output = await item.run();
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
