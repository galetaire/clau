'use strict';

// Clau's only state: where the sign-in pages are published and which resolver
// to ask. Passkeys live on your devices; the records live in your DNS zone.
const fs = require('fs');
const path = require('path');

const DATA = process.env.CLAU_DATA || path.join(__dirname, '..', '.dev-data');
const FILE = path.join(DATA, 'settings.json');
const DEFAULTS = {
  // The HTTPS hostname of the sign-in pages, e.g. id.galetaire. Part of every
  // device prefix and every passkey, so it shouldn't change once in use.
  hostname: '',
  // A Handshake resolver: Dit's port on the Umbrel by default
  resolver: process.env.CLAU_RESOLVER || 'host.docker.internal:5300',
  // The Handshake names you sign in with, as listed on the setup page. Only a
  // list to check: any name whose records point at Clau signs in, listed or not.
  names: [],
};

const HOST_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

function load() {
  try {
    // arrel: a pairing code from Clau 0.4.0 to 0.6.1, dropped with the pairing
    const {arrel, ...saved} = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    return {...DEFAULTS, ...saved};
  } catch (e) {
    return {...DEFAULTS};
  }
}

function save(settings) {
  fs.mkdirSync(DATA, {recursive: true});
  const tmp = `${FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(settings, null, 2) + '\n');
  fs.renameSync(tmp, FILE);
}

module.exports = {load, save, HOST_RE, DATA};
