# hns-login

Login with Handshake for Node sites. People sign in with their Handshake name:
your site sends them to the ID manager their name points to (such as
[Clau](https://github.com/galetaire/clau)), their passkey signs, and this
package checks the signature against the public key in their name's DNS zone.
There are no accounts or passwords, and the package has no dependencies.

It speaks both versions of the protocol:

- **Version 1** ([PROTOCOL-V1.md](https://github.com/galetaire/clau/blob/main/PROTOCOL-V1.md)),
  the default. Each signature is bound to your site, its challenge and the
  time, so it can't be replayed at another site. It also works with every
  passkey a name publishes.
- **Version 0**, as in the original
  [handshake-login](https://github.com/htools-org/handshake-login) library, if
  you opt in. Its signatures aren't bound to the site that asked. For it, this
  package also checks what the original library leaves out: the assertion
  type, the name's own ID manager, user presence, and every `_auth` record.

```
npm install hns-login
```

You need a Handshake resolver that validates DNSSEC, such as hnsd, HSD's
recursive resolver, or Dit on Umbrel.

## Use

```js
const {createLogin} = require('hns-login');

const login = createLogin({
  origin: 'https://example.com',   // your site; version 1 signatures are bound to it
  resolver: '127.0.0.1:5350',      // host:port, or an https:// DNS-over-HTTPS URL
  // callbackUrl: 'https://example.com/callback' (the default)
  // allowV0: false, requireDnssec: false, maxAge: 300
});

// 1. Start: find the name's ID manager and make a challenge
const {url, state} = await login.start('galetaire');
// Keep `state` in the person's session (it's plain JSON), then redirect to `url`.

// 2. Finish: the ID manager sends them to your callbackUrl with the response
//    in the URL's fragment, which only the browser sees. Your callback page
//    posts location.hash to the server, which checks it:
const result = await login.finish(fragment, state);
// Delete `state` now: each one is good for one try.
if (result.ok) {
  // result.name      'galetaire'
  // result.version   1
  // result.keyId     the passkey that signed, as published in the _auth record
  // result.dnssec    whether every record was validated
} else {
  // result.reason    why, in words you can show
}
```

`start()` throws if the name isn't a valid Handshake name or has no
`_idmanager` record. Pass `{version: 0}` to make a version 0 request, as sites
on the original library do. `finish()` never throws: it returns `{ok: false,
reason}` instead.

### A complete Express example

```js
const express = require('express');
const session = require('express-session');
const {createLogin} = require('hns-login');

const login = createLogin({origin: 'https://example.com', resolver: '127.0.0.1:5350'});
const app = express();
app.use(express.json(), session({secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: {sameSite: 'lax', secure: true}}));  // lax: the cookie must come back with the callback

app.post('/login', async (req, res) => {
  try {
    const {url, state} = await login.start(req.body.name);
    req.session.hnsLogin = state;
    res.json({url});            // the page then does location.href = url
  } catch (e) {
    res.status(400).json({error: e.message});
  }
});

// The callback page: hand the fragment to the server
app.get('/callback', (req, res) => res.send(`<script>
  fetch('/callback', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({response: location.hash})})
    .then(r => r.json()).then(r => { location.replace(r.ok ? '/' : '/login?error=' + encodeURIComponent(r.reason)); });
</script>`));

app.post('/callback', async (req, res) => {
  const state = req.session.hnsLogin;
  delete req.session.hnsLogin;  // single use
  const result = await login.finish(req.body.response, state);
  if (result.ok) req.session.user = result.name;
  res.json(result.ok ? {ok: true} : {ok: false, reason: result.reason});
});
```

For a complete site, with a page that shows each step of a sign-in, see the
[guestbook example](https://github.com/galetaire/clau/tree/main/examples/guestbook).

## Lower level

- `resolverLookup(server)` returns a `lookupTxt(name)` function that queries a
  resolver over UDP (with a TCP fallback) or DNS-over-HTTPS. It returns
  `{values, authenticated}`, where `authenticated` is the resolver's DNSSEC
  "validated" (AD) flag.
- `newRequest({name, callbackUrl, lookupTxt, version})` and
  `verifyResponse(fragment, {challenge, origin, name, lookupTxt, allowV0,
  requireDnssec, maxAge})` are what `createLogin` uses, for sites that run
  their own flow.
- `requestUrl`, `v1Binding`, `v1Challenge`, `CHALLENGE_RE` and `V1_TAG` are
  the protocol's pieces.
- For ID managers and setup tools: `prefix`, `authOwner`, `parseRecord`,
  `idManagerRecord`, `authRecord`, and `inspectAuthRecord`, which checks a
  published `_auth` value.

TypeScript types are included.

## What sites should know

- **Use a validating resolver.** The key comes from DNS, so trust in the
  sign-in is trust in the answers. With `requireDnssec: true`, sign-ins whose
  records the resolver didn't validate are refused.
- **Keep the state server-side and use it once.** The challenge in it is what
  makes a response good for one sign-in only.
- **The callback must be on your origin.** Version 1 signatures are bound to
  it, which `createLogin` checks for you.

## Source

The verifier lives in Clau, which uses it for its own test sign-ins:
[`docker/web/lib`](https://github.com/galetaire/clau/tree/main/docker/web/lib).
This package copies it at pack time (`npm run sync`), so both always run the
same code. Report issues at https://github.com/galetaire/clau/issues.
