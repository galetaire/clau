# Handshake guestbook

A guestbook you sign with your Handshake name. It's a small site that uses
Login with Handshake the way any site would, so you can try an ID manager such
as Clau from the outside: a different origin, a real callback, and other
people's names and ID managers.

It finds each name's ID manager through its `_idmanager` record, so it doesn't
depend on Clau. The verifier is Clau's `docker/web/lib/auth.js`
(`newRequest` and `verifyResponse`), the same code as the
[`hns-login`](../../packages/hns-login) npm package. Otherwise it only uses
Node's standard library.

## What it tests

- **Version 1 by default.** Signatures are bound to the guestbook's origin.
  Under *Test options* you can also accept version 0 as a fallback, or ask for
  version 0 only, the way a site on the original handshake-login library does.
- **Require DNSSEC**: refuse records the resolver didn't validate.
- **Single-use challenges**: sending the same response again fails.
- **Which passkey signed**: each signature shows the short form of the
  passkey's ID, as Clau's setup page does, plus its version and whether its
  records were validated.
- **`/debug`** shows the last sign-in from this browser step by step: the
  request, the decoded response, each check (origin, challenge, the signed
  text for version 1, user presence and verification, time, DNSSEC) and every
  DNS lookup with its answer.

## Run it

**On Umbrel**, install *Handshake guestbook* from the Clau app store, the same
community store as Clau. Open it from the Umbrel dashboard to reach its setup
page, behind the Umbrel login. Set its address, a name under one of yours such
as `guestbook.galetaire`, then follow the steps it shows:

1. In Castell, add the site and point it at `<your Umbrel's LAN address>:4752`.
2. Publish the A and TLSA records Castell gives you.
3. On each device you sign in from, trust DANE sites (Dit's DANE proxy, or
   Fingertip on a computer), as you do for Clau's sign-in pages.

The setup page also lists the messages, so you can delete spam.

**Elsewhere**, run `docker compose up -d --build` in this folder. The setup
page is at http://localhost:4751; publish port 4752 over HTTPS at the address
you set there.

| Variable | Default | |
| --- | --- | --- |
| `GUESTBOOK_HOSTNAME` | none | The starting address, until you set one in the setup page |
| `GUESTBOOK_RESOLVER` | `host.docker.internal:5300` | The starting resolver: `host:port` or a DNS-over-HTTPS URL |
| `GUESTBOOK_DATA` | `.dev-data` (`/data` in the image) | Where `settings.json` and `messages.json` are kept |
| `PORT` | `4800` (`3001` in the image) | The guestbook |
| `GUESTBOOK_ADMIN_PORT` | off (`3000` in the image) | The setup page; it only answers connections routed by Umbrel or from the container's gateway (Clau's `lib/source.js`) |
| `GUESTBOOK_HOST_PORT` | `PORT` | The guestbook's port on the host, shown in the setup page |

Sessions and sign-ins in progress are kept in memory, so restarting signs
everyone out. So does changing the address.

## Local development

Browsers treat `*.localhost` as secure, so the guestbook and Clau can both run
on your computer over plain HTTP. From the repository root:

```
node docker/web/test/support/fake-dns.js 5399 records.json
GUESTBOOK_HOSTNAME=guestbook.localhost GUESTBOOK_RESOLVER=127.0.0.1:5399 node examples/guestbook/server.js
```

Open http://guestbook.localhost:4800. `records.json` holds the
`_idmanager.<name>` and `_auth` records the stand-in resolver answers with,
for example the ones Clau's sign-in pages give you when you run Clau at
`id.localhost` (see Clau's README, *Development*).
