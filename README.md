# Clau

**Sign in with your Handshake name, using a passkey.** Clau
is a self-hosted Handshake ID manager for umbrelOS. Sites that support *Login
with Handshake* send you to Clau; your phone, computer or security key signs
with a passkey; the site checks the signature against the public key you
published in your name's DNS zone. No account, password or company in between.

Clau can also keep your Nostr key, encrypted with your password, and sign for
the Nostr apps you approve with the same passkey.

Sibling apps: [Dit](https://github.com/galetaire/dit) (Handshake resolver and
DANE proxy), [Castell](https://github.com/galetaire/castell) (HTTPS sites for
Handshake names), [Arrel](https://github.com/galetaire/arrel) (nameserver whose
DNSSEC keys only you hold).

## How a sign-in works

```
 site (example/)                 your browser                      Clau (id.galetaire)
 ───────────────                 ────────────                      ────────────────
 asks for your name ──────────>
 reads _idmanager.galetaire  ── "v=0;url=https://id.galetaire"
 redirects you with a challenge ───────────────────────────────>  shows who is asking
                                 passkey signs (fingerprint/PIN) <─ asks the authenticator
 <───────────── back to the site with name, public key, signature
 reads <prefix>._auth.galetaire ── fingerprint of your public key
 checks key + signature ── you're signed in as galetaire
```

Clau speaks the [handshake-login](https://github.com/htools-org/handshake-login)
protocol, version 0, WebAuthn strategy, so sites built on that library work with
it unchanged. Sites that ask for **version 1** ([PROTOCOL-V1.md](PROTOCOL-V1.md))
get a signature tied to their own origin and the time, so it can't be replayed
at another site; it uses the same records and passkeys.

The records go in your name's zone at your DNS host, next to Castell's A and
TLSA records (Handshake's on-chain records can't hold names under yours):

| Record | Value | Published |
|---|---|---|
| `_idmanager.<name>` TXT | `v=0;url=https://<Clau's hostname>` | once per name |
| `<prefix>._auth.<name>` TXT | `v=0;fingerprint=<sha256 of the public key>;keyId=<credential ID>;pubKey=<SPKI>` | once per passkey |

`<prefix>` is the first 16 hex characters of `sha256(<name> + <Clau's hostname>)`.
Clau's setup page and sign-in pages give you every value to copy.

## What Clau keeps

For sign-ins, nothing secret. Passkeys stay on your devices, and the public
keys live in DNS. `settings.json` holds the hostname of Clau's sign-in pages,
the resolver it asks and your list of names.

The [Nostr signer](#nostr-signer), if you use it, is different: `nostr.json`
holds your **Nostr secret key**, plus its names and the apps you connected. It's
encrypted with the setup page's password (scrypt and AES-256-GCM), which Clau
keeps nowhere. **If you forget the password, nobody can recover the key**: keep
your own copy of the nsec outside the Umbrel. The setup page shows it.

Before 0.9.0 the key was usually stored without encryption. The first time you
log in after updating, Clau shows your nsec to save, then encrypts the key.
Backups made before that can still hold it unencrypted: delete them if you can.

## Setup

1. **Install** Clau: in the Umbrel's App Store, open the menu, choose *Community
   App Stores*, add `https://github.com/galetaire/clau` and install Clau from
   it. Install [Dit](https://github.com/galetaire/dit) too for the lookups (Clau
   asks it on port 5300 of the Umbrel; another Handshake resolver works too, in
   **Settings**).
2. **Choose a password** the first time you open Clau: at least 12 characters,
   saved in your password manager. [It can't be reset](#if-you-forget-the-password).
3. **Choose the sign-in address** in Clau's setup page: a name under yours,
   such as `id.galetaire`. Choose it once: every passkey and record is tied to it.
   (A bare top-level name like `galetaire` looks like a public suffix to browsers,
   which can refuse passkeys for it.)
4. **Publish the sign-in pages with Castell**: add the site `id.galetaire`,
   forward it to `<your Umbrel's LAN address>:4750`, and publish the A and TLSA
   records it gives you.
5. **Trust DANE on your devices**: passkeys only work on HTTPS pages the
   browser trusts. Use Dit's DANE proxy (install its CA on each device) or
   Fingertip on a computer. `https://id.galetaire` must load with no warning.
6. **For each name**, add it in the setup page's **Names & passkeys** section
   and publish its `_idmanager` record. Clau keeps the list and
   shows each name's status; they can all use the same sign-in address.
7. **Add a passkey**: open `https://id.galetaire/#/register?name=galetaire` on the
   device that will hold it, create the passkey, publish the record it shows.
8. **Test a sign-in** from the setup page. Clau signs in the way a site would
   and verifies the result like a strict site (see
   [Verifying sign-ins](#verifying-sign-ins-in-your-own-apps)).

### After a restart or an update

Log in to Clau once. The Nostr key stays locked until you do, so your Nostr apps
can't sign. Signing in to sites doesn't need it. Logging out later, or the
automatic logout, doesn't lock the key again.

### If you forget the password

Nobody can recover or reset it, so you start over:

1. Make sure you have your nsec: this deletes the key Clau keeps.
2. Uninstall Clau from your Umbrel, install it again and choose a new password.
3. Set the **same sign-in address**. Your passkeys and records keep working.
4. Add your names again in **Names & passkeys**.
5. In **Nostr**, import your nsec, add its names and connect your apps again.

## Nostr signer

Clau can also keep your Nostr key and sign for your Nostr apps as a remote
signer ([NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md),
a "bunker"). The key stays on your Umbrel; apps send signing requests over
Nostr relays, encrypted with NIP-44 (NIP-04 for older apps). Each app is
**approved with your passkey**, the same one you use for Login with Handshake.

1. In the setup page's **Nostr** section, generate a key or import your
   nsec. Save a new key's nsec outside the Umbrel straight away. Then add the
   Handshake names that show it. One key can have several names (`belikebill`
   and `galetaire` both showing the same identity); you can approve apps with
   the passkey of any of them.
2. For each name, publish the `_nostr` record it shows, `v=nostr1;pk=<hex>` (the format in
   Castell's [NOSTR-RECORD.md](https://github.com/galetaire/castell/blob/main/NOSTR-RECORD.md)).
   If you use Castell, add the npub in the site's *Nostr identities* card
   instead: it publishes the same record and NIP-05's `nostr.json`.
3. To connect an app, open `https://id.galetaire/#/nostr` on a device with your
   passkey. Then either:
   - **Create a link**: approve with your passkey, then paste the
     `bunker://` link into the app. It works once, within 10 minutes.
   - **Paste the app's `nostrconnect://` link**, and approve with your passkey.

   An app that connects with an old link gets Clau's approval page instead
   (NIP-46's `auth_url`), if it supports that.

Approved apps can sign any event and encrypt or decrypt messages until you
remove them in the setup page, or they log out. The Nostr section lists them
with recent activity, and lets you rename them (many apps don't send a name). Approvals are version 1 sign-ins at Clau's own address,
checked against your name's `_auth` records like any other sign-in.

Clau's relays default to `wss://relay.primal.net`, `wss://nos.lol` and
`wss://bitcoiner.social`; change them on the Nostr page.
Apps that connect with their own `nostrconnect://` link are also answered on
the relays they name. A relay you remove from the list stays connected while an
app was connected through it: the Nostr page names those apps and lets you stop
using the relay. An app that knows none of your other relays then needs a new
link.

## Security

- The setup page asks for **its own password**, on top of the Umbrel login.
  It logs out after half an hour unused, and wrong passwords slow down after
  five. The page is plain HTTP behind Umbrel, so use a password you don't use
  elsewhere.
- That password also **encrypts the Nostr key**. Clau doesn't store the password
  or a hash of it, and the unlocked key is only in memory, so a restart locks
  it. No file can be deleted or replaced to get in.
- Encryption protects a copied file, disk or backup. It can't stop someone who
  **controls the Umbrel** while Clau is unlocked: they could read the key from
  memory, or change Clau to capture the password. Protect the Umbrel's login
  with two-factor authentication.
- The setup page only accepts connections routed by Umbrel, and changes need an
  `X-Clau` header.
- The public port (4750) serves only the sign-in pages, a lookup limited to
  `_idmanager` and `_auth` records, the test result, and the Nostr approval
  pages. Those do nothing without your passkey; unapproved requests expire
  after 10 minutes and are capped at 20.
- The Nostr signer verifies each request's signature (BIP-340) before
  decrypting it, ignores requests more than 10 minutes old, and answers only
  apps you approved. Its cryptography is Node's own, plus a Schnorr
  implementation tested against the BIP-340 and NIP-44 test vectors.
- The sign-in page always shows **which site is asking**. Only continue if you
  just asked that site to sign you in.
- Passkeys require user verification (fingerprint, face or PIN), are P-256
  (the only kind handshake-login verifies), and a second passkey on the same
  authenticator for the same name is refused.
- Pages can't be framed (`frame-ancestors 'none'`) and send no referrer.

### Verifying sign-ins in your own apps

Install [`hns-login`](packages/hns-login) from npm: `createLogin({origin,
resolver})` gives a site `start(name)` and `finish(fragment, state)`. It is
Clau's own verifier, packaged. Underneath,
`docker/web/lib/auth.js` (Node, no dependencies) has what a site needs:
`newRequest({name, callbackUrl, lookupTxt})` finds the name's ID manager and
makes a version 1 request; `verifyResponse(fragment, {challenge, origin, name,
lookupTxt})` checks the answer. It accepts version 1 only, unless you pass
`allowV0: true`; `requireDnssec: true` also refuses answers the resolver didn't
validate. For version 0 it still checks what the original library leaves out:
the assertion type, the name's own ID manager (origin and RP ID), user
presence, and the challenge in its proper base64url form.

[`examples/guestbook`](examples/guestbook) is a complete site built on it: a
guestbook you sign with your Handshake name, with a page that shows each step
of the last sign-in. It's the easiest way to try Clau from another site.

## Known limits

- **Version 0 sites read one passkey.** Every device using the same ID manager
  gets the same `<prefix>`, so several passkeys mean several TXT records at
  one name. Version 1 sites (and Clau) use them all, but the original library
  only reads the first record a resolver returns. If you sign in at version 0
  sites, use one passkey that syncs (Google Password Manager, iCloud Keychain),
  or your phone from your computer through the browser's QR code, and
  *replace* the record when you change device.
- **Version 0 signatures aren't bound to the site.** A malicious site could
  send you to Clau with another site's challenge. Clau warns on version 0
  requests and shows which site is asking; version 1 fixes it in the protocol.
- **Records are often longer than 255 characters**, the size of one TXT
  string (it depends on the credential ID). DNS hosts usually split long values
  for you; if yours doesn't, enter the two strings Clau shows.
- The original library compares the challenge in standard base64, while
  browsers write it in base64url: sites using it fail on challenges whose
  base64 contains `+` or `/`. Hex challenges usually avoid it. Not a Clau
  issue, but worth knowing if you build a site with it.

## Roadmap

- **Nostr signer**: per-app permissions, and a QR code for `bunker://` links.

## Development

```
cd docker/web
npm test                                        # no dependencies; some tests run a real Clau
node test/support/fake-dns.js 5399 records.json # a stand-in resolver (TXT from a JSON file)
CLAU_RESOLVER=127.0.0.1:5399 CLAU_HOST_PORT=3001 node server.js  # setup on :3000, sign-in pages on :3001
```

Chrome treats `http://id.localhost:3001` as secure, so passkeys work there for
testing: set the hostname to `id.localhost` (Clau then uses
`http://id.localhost:<CLAU_HOST_PORT>` as its address) and publish
`_idmanager.<name>` as `v=0;url=http://id.localhost:3001` in `records.json`.

| Variable | Default | |
|---|---|---|
| `PORT` | `3000` | The setup page |
| `CLAU_PUBLIC_PORT` | `3001` | The sign-in pages |
| `CLAU_HOST_PORT` | `4750` | The sign-in pages' port on the host |
| `CLAU_DATA` | `.dev-data` (`/data` in the image) | Where `settings.json` and `nostr.json` are kept |
| `CLAU_RESOLVER` | `host.docker.internal:5300` | The resolver, until you set one in the setup page |
| `CLAU_PROXY_HOST` | none | The app_proxy container of older umbrelOS versions, allowed to reach the setup page |
| `CLAU_TRUSTED_IPS` | none | Other addresses allowed to reach it, separated by commas |
| `CLAU_ALLOW_ANY_SOURCE` | off | `true` lets any address reach it |

### Releasing Clau

1. Set the new version in `clau-id/umbrel-app.yml` (with its `releaseNotes`),
   `clau-id/docker-compose.yml` (the image's tag) and `docker/web/package.json`.
2. Run the tests, commit and push to `main`.

The *Build Clau image* workflow then publishes
`ghcr.io/galetaire/clau:<version>` for amd64 and arm64. It doesn't run the tests.

### Releasing hns-login

The npm package (`packages/hns-login`) is Clau's `docker/web/lib/auth.js` and
`dns.js`. To release a change to them:

1. Bump `version` in `packages/hns-login/package.json` and commit.
2. Tag that commit `hns-login-v<version>` and push the tag:
   `git tag hns-login-v0.2.0 && git push origin hns-login-v0.2.0`.

The *Publish hns-login to npm* workflow then runs Clau's and the package's
tests and publishes, authenticated by npm's trusted publishing (no token is
stored on GitHub).
