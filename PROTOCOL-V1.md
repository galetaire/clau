# Login with Handshake, version 1

Version `1`, draft. Implemented in Clau since 0.2.0 (ID manager and
verifier) and in [`hns-login`](packages/hns-login) (verifier, on npm).

Version 1 changes one thing in the [handshake-login](https://github.com/htools-org/handshake-login)
protocol (version 0, WebAuthn strategy): **what the passkey signs**. In version 0
it signs the site's challenge as is, so a malicious site can send you to your ID
manager with another site's challenge and replay your signature there. In
version 1 it signs the challenge together with the asking site's origin and
the time, so a signature only works at the site you saw on the sign-in page,
for a few minutes.

It keeps everything else, so nobody has to republish anything:

- the same records, `_idmanager.<name>` and `<prefix>._auth.<name>`;
- the same passkeys (the RP ID is still the ID manager's hostname);
- the same request URL, with `v=1` added. An ID manager that only knows
  version 0 ignores it and answers in version 0; the site then decides whether
  to accept that.

## Records (unchanged)

| Owner | Value |
|---|---|
| `_idmanager.<name>` | `v=0;url=https://<ID manager>` |
| `<prefix>._auth.<name>` | `v=0;fingerprint=<hex sha256 of the PEM key>;keyId=<base64 credential ID>;pubKey=<base64 SPKI>` |

`<prefix>` is the first 16 hex characters of `sha256(<name> + <ID manager hostname>)`.
A name can publish **several** `_auth` records at that owner, one per passkey:
version 1 verifiers pick the record by credential ID.

## Request

The site makes a challenge: 16 to 256 printable ASCII characters, no spaces
(24 random bytes in base64url is a good choice). It keeps the name and the
challenge, for example in its session, and sends the user to:

```
https://<ID manager>/#/login?state=<b64 challenge>&id=<b64 name>&callbackUrl=<b64 callback URL>&v=1
```

`b64` is standard base64, as in version 0. The callback URL should be
`https://` (`http://` only for `localhost`).

## Signing

The ID manager shows the callback URL's host ("Sign in to shop.example") and
asks the authenticator for an assertion with:

- `rpId`: the ID manager's hostname;
- `userVerification: "required"`;
- `allowCredentials`: the credential IDs in the name's `_auth` records;
- `challenge`: **SHA-256 of the binding**, the UTF-8 text

```
hns-login/1\n<name>\n<origin of the callback URL>\n<challenge>\n<time>
```

where `<name>` is lower-case, the origin is `scheme://host[:port]` as the
URL standard serializes it, and `<time>` is the current Unix time in seconds,
in decimal.

## Response

The ID manager sends the user to the callback URL with this fragment:

```
#hns-login=<base64url of the JSON below>
```

```json
{
  "v": 1,
  "name": "galetaire",
  "time": 1795880000,
  "keyId": "<base64url credential ID>",
  "clientDataJSON": "<base64url>",
  "authenticatorData": "<base64url>",
  "signature": "<base64url, DER ECDSA>"
}
```

Unlike version 0, the response carries no public key: the site takes it from
DNS. A fragment that doesn't start with `hns-login=` is a version 0 response.

## Verifying

With a **DNSSEC-validating** Handshake resolver (an answer that isn't validated
proves nothing), the site:

1. Reads the response; `v` is `1`, `name` is the name it asked for, and `time`
   is within 5 minutes of its clock.
2. Reads `_idmanager.<name>`: its URL's origin is the **ID manager origin**,
   its hostname the **RP ID**.
3. Checks `clientDataJSON`: `type` is `webauthn.get`, `origin` is the ID manager
   origin, `crossOrigin` isn't `true`, and `challenge` is the base64url of
   SHA-256 of the binding, computed with **its own origin** and the challenge
   it kept.
4. Checks `authenticatorData`: the first 32 bytes are SHA-256 of the RP ID, and
   both the user present (`0x01`) and user verified (`0x04`) flags are set.
5. Reads `<prefix>._auth.<name>` (prefix from the RP ID), takes the record whose
   `keyId` is the response's credential ID, and checks that its `fingerprint`
   matches its `pubKey` (as a PEM, as in version 0).
6. Verifies the ECDSA P-256 signature over `authenticatorData || SHA-256(clientDataJSON)`
   with that key.
7. Forgets the challenge, so the response can't be used twice.

`verifyResponse()` in [`docker/web/lib/auth.js`](docker/web/lib/auth.js) does
steps 1 to 6 (Node, no dependencies); `newRequest()` starts a sign-in. Sites can
use the same code from npm, as `hns-login`.

## Version 0 responses

A site that gets a version 0 response knows the ID manager doesn't support
version 1. It may accept it, verified as version 0 (Clau's verifier does that
with `allowV0: true`), or refuse it and ask the user to use an ID manager that
supports version 1. Accepting it keeps version 0's weakness for that sign-in.

## Why this shape

- **The origin, not the full callback URL**: what the user is shown, and what
  the site knows for sure about itself behind proxies.
- **The time**: lets a site reject old responses even if it keeps challenges
  around for a while; 5 minutes leaves room for clock drift.
- **Hashing the binding**: WebAuthn's challenge is opaque bytes, and
  `clientDataJSON` already carries it, so nothing else in WebAuthn changes.
- **Key from DNS by credential ID**: the response can't point the site at a
  key, and several passkeys per name just work.
