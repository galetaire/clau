'use strict';

// Login with Handshake for Node sites: send people to their name's ID manager
// and check the passkey signature that comes back against the key in their
// name's DNS zone. Versions 0 and 1 of the protocol (PROTOCOL-V1.md in
// github.com/galetaire/clau). No dependencies.
const auth = require('./lib/auth');
const dns = require('./lib/dns');

// A lookupTxt function that asks a Handshake resolver: "host", "host:port" or
// an https:// DNS-over-HTTPS URL. It should validate DNSSEC (Dit, hnsd and
// HSD's resolver do), so verifyResponse can tell whether records were validated.
function resolverLookup(server) {
  if (!/^https:\/\//i.test(server)) dns.parseServer(server); // throws on a bad address
  return async name => {
    const response = await dns.query(server, name, 'TXT');
    return {values: response.answers.map(answer => answer.value), authenticated: response.authenticated};
  };
}

// The usual way in: one object per site.
//   origin         the site's origin, e.g. https://example.com (version 1 binds to it)
//   resolver       a Handshake resolver for resolverLookup(), or
//   lookupTxt      your own name -> {values, authenticated} (or [values])
//   callbackUrl    where ID managers send people back (default <origin>/callback)
//   allowV0        accept version 0 responses, which aren't bound to the site
//   requireDnssec  refuse records the resolver didn't validate
//   maxAge         how old a version 1 signature may be, in seconds (default 300)
function createLogin(options = {}) {
  let origin;
  try {
    origin = new URL(options.origin).origin;
  } catch (e) {
    throw new TypeError('createLogin needs the site\'s origin, e.g. {origin: "https://example.com"}');
  }
  if (origin === 'null') throw new TypeError('createLogin needs an http(s) origin');
  const lookupTxt = options.lookupTxt || (options.resolver && resolverLookup(options.resolver));
  if (typeof lookupTxt !== 'function') throw new TypeError('createLogin needs a resolver (e.g. "127.0.0.1:5350") or a lookupTxt function');
  const callbackUrl = options.callbackUrl || `${origin}/callback`;
  if (new URL(callbackUrl).origin !== origin) throw new TypeError('callbackUrl must be on the site\'s origin, which signatures are bound to');
  const {allowV0 = false, requireDnssec = false, maxAge} = options;

  return {
    origin,
    lookupTxt,

    // Starts a sign-in as `name`. Send the person to `url`, and keep `state`
    // (in their session, not in the URL) for finish(). Use each state once.
    // version: 0 leaves v=1 out of the request, as sites on the original library do.
    async start(name, {version = 1} = {}) {
      const request = await auth.newRequest({name, callbackUrl, lookupTxt, version});
      return {
        url: request.url,
        state: {name: request.name, challenge: request.challenge, version: version === 0 ? 0 : 1, idManager: request.idManager, createdAt: Date.now()},
      };
    },

    // Checks what the ID manager sent back: the callback URL's fragment
    // (location.hash, sent to the server by the callback page).
    // Returns {ok: true, name, version, keyId, dnssec, userVerified} or {ok: false, reason}.
    async finish(fragment, state) {
      if (!state || !state.challenge || !state.name) return {ok: false, reason: 'no sign-in in progress'};
      return auth.verifyResponse(fragment, {
        challenge: state.challenge, origin, name: state.name, lookupTxt,
        allowV0: allowV0 || state.version === 0, requireDnssec, ...(maxAge ? {maxAge} : {}),
      });
    },
  };
}

module.exports = {
  createLogin,
  resolverLookup,
  // The building blocks, for sites that keep their own flow
  newRequest: auth.newRequest,
  verifyResponse: auth.verifyResponse,
  requestUrl: auth.requestUrl,
  v1Binding: auth.v1Binding,
  v1Challenge: auth.v1Challenge,
  CHALLENGE_RE: auth.CHALLENGE_RE,
  V1_TAG: auth.V1_TAG,
  // Records, for ID managers and setup tools
  prefix: auth.prefix,
  authOwner: auth.authOwner,
  parseRecord: auth.parseRecord,
  idManagerRecord: auth.idManagerRecord,
  authRecord: auth.authRecord,
  inspectAuthRecord: auth.inspectAuthRecord,
};
