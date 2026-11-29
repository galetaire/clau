'use strict';

// Publishing Clau's records into Arrel, the DNS app on the same Umbrel that
// signs the owner's zones (github.com/galetaire/arrel). Arrel's Connection page
// makes a pairing code; pasted into Clau's settings, it lets Clau write only
// these TXT records in names Arrel serves:
//   _idmanager          live at once (from the setup page, behind the Umbrel login)
//   _nostr              live at once (idem)
//   <prefix>._auth      a new passkey: Arrel keeps it pending until the owner
//                       approves it there, because the page that makes passkeys
//                       is public. Removing one needs no approval.
// Arrel is reached over the Umbrel's internal Docker network; nothing is published.
const DEFAULT_ADDRESS = process.env.CLAU_ARREL || 'arrel-dns_server_1:3001';
const TIMEOUT = 8000;
const CODE_RE = /^arrel1_[A-Za-z0-9_-]{43}$/;
const ADDRESS_RE = /^[A-Za-z0-9.-]+(:\d{1,5})?$/;

class ArrelError extends Error {}

const configured = settings => !!(settings.arrel && settings.arrel.code);
const address = settings => (settings.arrel && settings.arrel.address) || DEFAULT_ADDRESS;

async function call(settings, method, path, body) {
  if (!configured(settings)) throw new ArrelError('Clau is not paired with Arrel.');
  let res;
  try {
    res = await fetch(`http://${address(settings)}${path}`, {
      method,
      headers: {Authorization: `Bearer ${settings.arrel.code}`, ...(body ? {'Content-Type': 'application/json'} : {})},
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(TIMEOUT),
    });
  } catch (e) {
    throw new ArrelError(`Arrel didn't answer at ${address(settings)} (${e.cause ? e.cause.code || e.cause.message : e.message}). Is Arrel installed and running?`);
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) throw new ArrelError('Arrel refused the pairing code: make a new one on Arrel\'s Connection page and enter it in Settings.');
  if (!res.ok) throw new ArrelError(data.error || `Arrel answered HTTP ${res.status}.`);
  return data;
}

// {zones: [{name, records: [{owner, value, status: 'live' | 'pending'}]}]}
const zones = settings => call(settings, 'GET', '/v1/zones');

// The record at owner (relative to the zone) should hold value: {status, records}
const put = (settings, zone, owner, value) => call(settings, 'PUT', `/v1/zones/${encodeURIComponent(zone)}/records/${encodeURIComponent(owner)}`, {value});

const remove = (settings, zone, owner, value) => call(settings, 'POST', `/v1/zones/${encodeURIComponent(zone)}/records/${encodeURIComponent(owner)}/remove`, {value});

module.exports = {DEFAULT_ADDRESS, CODE_RE, ADDRESS_RE, ArrelError, configured, address, zones, put, remove};
