# ENCRYPTED R US

End-to-end encrypted chat built for Tor Browser. No accounts, no passwords,
no email, no phone — **your device is the account**. The relay is a dumb
pipe that never sees a key, a name, or a single byte of plaintext.

## Run it

**Windows:** double-click `start-erus.bat` — your machine becomes the server
(it hosts the site *and* relays ciphertext), then opens the app. If
`cloudflared` is on PATH it also opens a public tunnel — your computer is
online, reachable at a real `https://` URL, no router config needed.

**GitHub Pages front door:** `deploy-github.bat` publishes `site/` via GitHub
Actions (`https://<you>.github.io/<repo>/`). Pages is pure static hosting —
no server logic — so links carry the door as `?d=<token>&r=<relay>`; the
page loads for anyone, but without a fresh token the relay handshake is
refused and the app sits inert at "offline" (the *real* gate is the relay's
`?k=` check, not the page). Needs `gh auth login` once (GitHub CLI), a public
repo, and `start-erus.bat` running for the relay.

**Netlify front door (alternative):** `deploy-netlify.bat` puts the client +
the rotating door on Netlify (`https://<you>.netlify.app/x/<token>/`).
Netlify can't run WebSockets, so the ciphertext **relay stays on your
machine** behind the cloudflared tunnel — the edge function gates entry, and
the posted links carry the relay origin as an HMAC-signed `?r=` param so
nobody can re-point them. Needs one `netlify login` (free account) and
`server/secret.txt` set as `ERUS_SECRET` on Netlify (the bat does both).

## The rotating door

The site only exists at `http://<host>:8787/x/<token>/`. The token is an
HMAC of a per-boot secret + the current 10-minute time bucket:

- **A new link every 10 min.** Watch the `door` lines in the server console,
  read `server/current-door-8787.txt`, or — if `server/webhook.txt` (or
  `ERUS_WEBHOOK`) is set — each new link posts to your Discord webhook as a
  branded embed (silent push).
- **Stale links die** ~10–20 min after issue (`ERUS_ENTRY_GRACE` buckets).
- **Everything else is a dead end** — bare `/`, forged tokens, path
  traversal: all 404. Probing the host finds a blank, dead server.
- Once inside, your WebSocket handshake carries the token with a 1 h grace
  (`ERUS_WS_GRACE`) so a live session isn't kicked by rotation.
- **Embed thumbnail:** the relay generates and serves `/i/door.png` (its only
  ungated asset — a logo reveals nothing). Set `server/base-url.txt` (or
  `ERUS_BASE`) to your public tunnel/onion URL and the embed image + link
  become publicly reachable.
- **Split deployment:** with `server/site-url.txt` (or `ERUS_SITE`) set to
  your Netlify/GitHub URL, Discord posts + console `net` lines point there.
  Netlify: `/x/<tok>/?r=<relay>&rs=<sig>` (edge-verified). GitHub Pages:
  `/?d=<tok>&r=<relay>` (no edge exists, so `r` can't be signed there — the
  relay is untrusted by design anyway). The `?d=`/token value doubles as the
  relay's `?k=` handshake credential — same `server/secret.txt`.
- Tunable: `ERUS_DOOR_TTL` (seconds per token), `ERUS_ENTRY_GRACE`,
  `ERUS_WS_GRACE` (buckets).

Sharing publicly: append the current `/x/<token>/` path to your tunnel or
onion URL — e.g. `https://random.trycloudflare.com/x/<token>/` or
`http://<yours>.onion/x/<token>/`.

**Manual:** 

```bash
cd server
npm install
node server.js            # serves the app + relay on :8787
```

Open `http://127.0.0.1:8787` — preferably in **Tor Browser**. To let others
reach your machine, either port-forward `8787` on your router (clearnet, use
with a tunnel for TLS) or — better — run a Tor onion service pointed at
`127.0.0.1:8787` and share the `.onion` address (see *Getting hit offline*).

## How identity works

- First launch generates an **ECDH + ECDSA keypair** on the device and stores
  it in IndexedDB. That's the whole login system. Come back tomorrow → you're
  logged in. Nothing to type, nothing to steal, nothing to phish.
- Your visible handle is `name#ID` where ID = base32(SHA-256(public key)).
  Names are free to pick — **the ID can't be faked**, which is what actually
  tells people apart.
- *Why not a real hardware ID?* Browsers refuse to expose one — deliberately.
  A hardware ID would make you **less** anonymous, not more (one permanent
  number tied to a physical machine). A device keypair is the same "remember
  this machine" UX without the permanent hardware leash.
- Move machines with **Settings → export identity** (`.key` file). Guard it
  like a seed phrase — it IS the account.

## What is encrypted, exactly

| layer | what happens |
|---|---|
| room messages | AES-256-GCM, key = HKDF(invite secret). Invite codes live in `#fragment` — never sent over the wire. |
| **secure rooms** | invite = `erus1.label.secret.ownerFp` — lobby + content keys. Joiners land in the lobby (sealed); the owner grants the epoch content key per-member over ECDH. Kick = epoch rotation: new CK re-granted to survivors only — cryptographically excluded, not just muted. Owner authority is pinned by the invite fp; all admin envelopes are ECDSA-signed. |
| sender authenticity | every message ECDSA-signed; forged names/senders are dropped |
| direct messages | ping-pong **DH ratchet** — new ephemeral key each direction change, old privates discarded → forward secrecy |
| presence | announces are signed; relay caches only the signed envelope |
| local history | every record AES-GCM sealed under a key derived from your private key — the IndexedDB files on disk are ciphertext |
| metadata | relay sees: a room tag (HMAC, not the name), envelope sizes, timing. Nothing else exists to see. |

## What the relay can't do

Read messages. Enumerate rooms (tags are keyed hashes). Recover history after
restart (backlog is RAM-only, TTL 15min). Produce logs (there are none).
Get subpoenaed for plaintext (there is none).

## Getting hit offline

No system is unkillable — anyone claiming otherwise is lying to you. What we
did instead:

- **Relay is disposable.** One file, one dep, zero state. Re-deploy on a new
  host/onion in ~30s; clients fail over automatically (Settings → extra relays).
- **No central point worth seizing.** No database, no user table, no logs.
- **Onion hosting:** run the relay anywhere, add a hidden service:

  ```
  # torrc
  HiddenServiceDir /var/lib/tor/erus/
  HiddenServicePort 80 127.0.0.1:8787
  ```

  Then share `http://<your>.onion` — Tor Browser treats onion sites as a
  secure context, so WebCrypto works.
- **Scraping resistance:** no public room list, no API, rate-limited relay,
  backlog only to subscribers, everything on the wire already ciphertext.

## Panic

`Esc Esc Esc` → every IndexedDB database is deleted and the page jumps to
`about:blank`. Identity, keys, history — gone in <100ms.

## Verify a conversation

In a DM, hit **verify** and compare the safety number out-of-band. If it
matches on both screens, there is no MITM — provably, not by policy.

## Honest limitations (read this)

- **If your device is seized while unlocked, the identity is there.** Use a
  recovery file, use the panic button, use full-disk encryption.
- **Tor protects the transport.** This app adds content protection. If Tor
  itself is defeated (global passive adversary), metadata can exist.
- **Code can't be hidden from DevTools.** That's not how browsers work. What
  we do instead: zero third-party scripts, strict CSP, and everything stored
  is ciphertext. A hostile inspector finds ciphertext and obfuscated envelopes,
  not your messages.
- **Out-of-order DMs across a ratchet rotation may not decrypt** (old keys are
  deliberately gone — that's the forward secrecy working).
- This is a solid, honest privacy tool — not magic. Nation-state adversaries
  have capabilities no web app can counter (endpoint compromise, implants).

## Layout

```
site/                 everything Netlify serves (and what the relay serves)
  index.html          app shell
  css/style.css       phosphor-terminal skin
  js/crypto.js        WebCrypto wrappers (ECDH/ECDSA/HKDF/AES-GCM)
  js/protocol.js      envelopes, announce, room seal, DM ratchet
  js/identity.js      device-bound keypair, recovery files, panic wipe
  js/store.js         AES-GCM encrypted local history
  js/net.js           multi-relay failover client
  i/door.png          generated logo — the one ungated asset
netlify.toml          publish=site, edge fn dir
netlify/edge-functions/door.js   the rotating door, Deno/WebCrypto flavor
.github/workflows/pages.yml      github pages deploy of site/
server/server.js      dumb stateless relay + static host (deps: ws)
server/online.js      cloudflared wrapper — keeps the tunnel alive
test/                 node test harnesses — run `node test/crypto.test.mjs`,
                      `test/e2e.test.mjs`, `test/secure-room.test.mjs`
```
