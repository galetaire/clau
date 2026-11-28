# Handshake guestbook

A guestbook you sign with your Handshake name. It's a small site that uses
Login with Handshake the way any site would, so you can try an ID manager such
as Clau from the outside: a different origin, a real callback, and other
people's names and ID managers.

It finds each name's ID manager through its `_idmanager` record, so it doesn't
depend on Clau. The verifier is Clau's `docker/web/lib/auth.js`
(`newRequest` and `verifyResponse`). Node's standard library only, no npm
packages.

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

Set where people open it, since version 1 signatures are bound to that origin,
and point it at a DNSSEC-validating Handshake resolver, such as Dit's DNS port
on an Umbrel:

```
docker compose up -d --build     # from this folder; edit docker-compose.yml first
```

Then publish port 4800 over HTTPS at that name. With Castell, for example, add
the site `guestbook.<your name>`, point it at `<your Umbrel's LAN address>:4800`,
and publish the A and TLSA records it gives you. Your browser needs to trust
DANE sites (Dit's DANE proxy, or Fingertip), as it does for Clau's sign-in
pages.

| Variable | Default | |
| --- | --- | --- |
| `GUESTBOOK_ORIGIN` | `http://guestbook.localhost:4800` | The address people open; signatures are bound to it |
| `GUESTBOOK_RESOLVER` | `host.docker.internal:5300` | `host:port` or a DNS-over-HTTPS URL |
| `GUESTBOOK_DATA` | `.dev-data` (`/data` in the image) | Where `messages.json` is kept |
| `PORT` | `4800` | |

Sessions and sign-ins in progress are kept in memory, so restarting signs
everyone out. Messages are kept in `messages.json`.

## Local development

Browsers treat `*.localhost` as secure, so the guestbook and Clau can both run
on your computer over plain HTTP. From the repository root:

```
node docker/web/test/support/fake-dns.js 5399 records.json
GUESTBOOK_RESOLVER=127.0.0.1:5399 node examples/guestbook/server.js
```

Open http://guestbook.localhost:4800. `records.json` holds the
`_idmanager.<name>` and `_auth` records the stand-in resolver answers with,
for example the ones Clau's sign-in pages give you when you run Clau at
`id.localhost` (see Clau's README, *Development*).
