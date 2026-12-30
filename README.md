# Clau

**Sign in with your Handshake name, using a passkey.** Clau ("key" in Catalan)
is a self-hosted Handshake ID manager for umbrelOS. Sites that support *Login
with Handshake* send you to Clau; your phone, computer or security key signs
with a passkey; the site checks the signature against the public key you
published in your name's DNS zone. No account, password or company in between.

Sibling apps: [Dit](https://github.com/galetaire/dit) (Handshake resolver and
DANE proxy), [Castell](https://github.com/galetaire/castell) (HTTPS sites for
Handshake names), [Finestra](https://github.com/galetaire/finestra).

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
at another site; it uses the same records and passkeys. The records, in your name's zone at your DNS host (Handshake
on-chain records can't hold names under yours, so these go where Castell's A
and TLSA records go, e.g. Yeil):

| Record | Value | Published |
|---|---|---|
| `_idmanager.<name>` TXT | `v=0;url=https://<Clau's hostname>` | once per name |
| `<prefix>._auth.<name>` TXT | `v=0;fingerprint=<sha256 of the public key>;keyId=<credential ID>;pubKey=<SPKI>` | once per passkey |

`<prefix>` is the first 16 hex characters of `sha256(<name> + <Clau's hostname>)`.
Clau's setup page and sign-in pages give you every value to copy.

## What Clau keeps

For sign-ins, nothing secret. Passkeys stay on your devices, and the public
keys live in DNS. `settings.json` holds the hostname of Clau's sign-in pages and
the resolver it asks.

The [Nostr signer](#nostr-signer), if you use it, is different: `nostr.json`
holds your **Nostr secret key**, plus the apps you connected, and it's in your
Umbrel's backups. [Set a password](#protecting-the-key) to encrypt it, and
keep your own copy of the nsec as well.

## Setup

1. **Install** Clau, and [Dit](https://github.com/galetaire/dit) for the
   lookups (Clau asks Dit on port 5300 of the Umbrel; another Handshake
   resolver works too, see the setup page).
2. **Choose the sign-in address** in Clau's setup page: a name under yours,
   such as `id.galetaire`. Choose it once: every passkey and record is tied to it.
   (A bare top-level name like `galetaire` looks like a public suffix to browsers,
   which can refuse passkeys for it.)
3. **Publish the sign-in pages with Castell**: add the site `id.galetaire`,
   forward it to `<your Umbrel's LAN address>:4750`, and publish the A and TLSA
   records it gives you.
4. **Trust DANE on your devices**: passkeys only work on HTTPS pages the
   browser trusts. Use Dit's DANE proxy (install its CA on each device) or
   Fingertip on a computer. `https://id.galetaire` must load with no warning.
5. **For each name**, add it in the setup page's **Names & passkeys** section and publish its
   `_idmanager` record. Clau keeps the list and shows each name's status; any
   number of names can use the same sign-in address.
6. **Add a passkey**: open `https://id.galetaire/#/register?name=galetaire` on the
   device that will hold it, create the passkey, publish the record it shows.
7. **Test a sign-in** from the setup page. Clau signs in the way a site would
   and verifies the result like a strict site (see below).

## Nostr signer

Clau can also keep your Nostr key and sign for your Nostr apps as a remote
signer ([NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md),
a "bunker"). The key stays on your Umbrel; apps send signing requests over
Nostr relays, encrypted with NIP-44 (NIP-04 for older apps). Each app is
**approved with your passkey**, the same one you use for Login with Handshake.

1. In the setup page's **Nostr** section, generate a key or import your
   nsec, and add the Handshake names that show it. One key can have several
   names (`belikebill` and `galetaire` both showing the same identity); you can
   approve apps with the passkey of any of them.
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
with recent activity. Approvals are version 1 sign-ins at Clau's own address,
checked against your name's `_auth` records like any other sign-in.

Clau's relays default to `wss://relay.primal.net`, `wss://nos.lol` and
`wss://bitcoiner.social`; change them on the Nostr page.
Apps that connect with their own `nostrconnect://` link are also answered on
the relays they name.

### Protecting the key

**Set a password** on the setup page's Nostr section. It encrypts
`nostr.json` (scrypt and AES-256-GCM), so a copy of the file, from the Umbrel
or its backups, is useless without it. Encrypted with the key are its names,
the connected apps, and the sign-in address and resolver you confirmed: editing
Clau's files can't slip in another one.

- **After every restart or update, Clau is locked**: Nostr apps can't sign
  until you enter the password (setup page, Nostr, *Unlock*). Login with
  Handshake keeps working.
- **If you forget it, nobody can recover the key from Clau.** Keep your own
  copy of the nsec. To start over, delete `nostr.json` from Clau's data folder
  and restart Clau.
- Copies made before the password was set, such as older Umbrel backups, still
  hold the key unencrypted.

**The Umbrel login alone isn't enough** to take the key or get around these
protections. The setup page asks for the passkey of one of the key's names, or
for the password, to:

- show, replace or remove the key, or change its password;
- add or remove the key's names, since their passkeys approve apps. The last
  one can't be removed while there is a key;
- change the sign-in address or the resolver, which decide what passkeys are
  checked against. A resolver that doesn't answer is refused.

You confirm at `https://id.galetaire/#/confirm`, on that device or another,
and the nsec only ever appears there. If that page stops working, the setup
page also takes the password for everything but the nsec and the password
itself; it's plain HTTP, so only as a last resort. Password attempts have to
start from the setup page, and slow down after five wrong ones.

Without a password, a key with a name is protected by the passkey alone, and
the file is readable: anyone who reaches the Umbrel's terminal, files or
backups can copy the key.

**What this can't stop**: someone with full control of the Umbrel while Clau
is unlocked, who could change Clau itself or read its memory. Protect the
Umbrel's login with two-factor authentication.

## Security

- The setup page is behind the Umbrel login and only accepts connections
  routed by Umbrel; changes need an `X-Clau` header, and those that affect the
  Nostr key [need your passkey or its password](#protecting-the-key). The
  public port (4750) serves only the sign-in pages, a lookup limited to
  `_idmanager` and `_auth` records, the test result, and the pages where you
  approve apps and confirm changes. Those do nothing without your passkey or password;
  unapproved requests expire after 10 minutes and are capped at 20.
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
presence, and the challenge in its proper base64url form. Castell or Finestra
can use it to add "Sign in with your Handshake name".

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

- **Sign-in for the sibling apps** with `lib/auth.js`.
- **Nostr signer**: per-app permissions, and a QR code for `bunker://` links.

## Development

```
cd docker/web
npm test                                        # unit tests, no dependencies
node test/support/fake-dns.js 5399 records.json # a stand-in resolver (TXT from a JSON file)
CLAU_RESOLVER=127.0.0.1:5399 CLAU_HOST_PORT=3001 node server.js  # setup on :3000, sign-in pages on :3001
```

Chrome treats `http://id.localhost:3001` as secure, so passkeys work there for
testing: set the hostname to `id.localhost` (Clau then uses
`http://id.localhost:<CLAU_HOST_PORT>` as its address) and publish
`_idmanager.<name>` as `v=0;url=http://id.localhost:3001` in `records.json`.

Environment variables: `PORT`, `CLAU_PUBLIC_PORT`, `CLAU_HOST_PORT`,
`CLAU_DATA`, `CLAU_RESOLVER`, `CLAU_PROXY_HOST`, `CLAU_TRUSTED_IPS`,
`CLAU_ALLOW_ANY_SOURCE`.

### Releasing hns-login

The npm package (`packages/hns-login`) is Clau's `docker/web/lib/auth.js` and
`dns.js`. To release a change to them:

1. Bump `version` in `packages/hns-login/package.json` and commit.
2. Tag that commit `hns-login-v<version>` and push the tag:
   `git tag hns-login-v0.2.0 && git push origin hns-login-v0.2.0`.

The *Publish hns-login to npm* workflow then runs Clau's and the package's
tests and publishes, authenticated by npm's trusted publishing (no token is
stored on GitHub).
