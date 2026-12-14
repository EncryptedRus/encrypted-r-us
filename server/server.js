/* ENCRYPTED R US — relay.
 * A deliberately dumb pipe: forwards opaque envelopes between opaque room
 * tags, holds a tiny TTL'd backlog in RAM so late joiners catch up, keeps
 * zero logs and writes nothing to disk. It cannot read a single message —
 * all crypto happens client-side. Re-deploy anywhere in seconds; clients
 * fail over automatically.
 *
 *   npm i && node server.js [--port 8787]
 *
 * Behind Tor: run this on a host, point an onion service at the port,
 * add wss://youronion.onion/ws (or ws://) to RELAYS in js/net.js / app config.
 */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = (() => {
  const i = process.argv.indexOf('--port');
  return i > -1 ? +process.argv[i + 1] : +process.env.PORT || 8787;
})();
const ROOT = path.join(__dirname, '..', 'site');

// conf files live in server/ (gitignored) — never inside the served tree
const readConf = f => { try { return fs.readFileSync(path.join(__dirname, f), 'utf8').trim(); } catch { return ''; } };

// ---- rotating door ------------------------------------------------------
// The site only exists at /x/<token>/. token = HMAC(secret, timebucket);
// a new one every DOOR_TTL seconds. Old tokens 404 after ENTRY_GRACE buckets.
// Share the fresh link; probes and stale links find nothing.
// SECRET is shared with the Netlify edge function when the site is deployed
// there — pin it via ERUS_SECRET (hex) or server/secret.txt so both ends
// mint the same tokens. Random per-boot fallback = local-only mode.
const DOOR_TTL   = (+process.env.ERUS_DOOR_TTL   || 600) * 1000; // rotate every 10 min
const ENTRY_GRACE = +process.env.ERUS_ENTRY_GRACE || 1;          // link dies ~10-20 min out
const WS_GRACE    = +process.env.ERUS_WS_GRACE    || 6;          // ws reconnects ok ~1h
const SECRET = (() => {
  const hex = process.env.ERUS_SECRET || readConf('secret.txt');
  if (hex) return Buffer.from(hex, 'hex');
  console.log('door  no ERUS_SECRET/secret.txt — per-boot secret (netlify mode needs a pinned one)');
  return crypto.randomBytes(32);
})();

const bucket = () => Math.floor(Date.now() / DOOR_TTL);
const tok = b =>
  crypto.createHmac('sha256', SECRET).update('erus-door|' + b).digest('base64url').slice(0, 16);
const validTok = (t, grace) => {
  for (let i = 0; i <= grace; i++) if (t === tok(bucket() - i)) return true;
  return false;
};
const doorPath = () => `/x/${tok(bucket())}`;

// optional push: webhook from env, or server/webhook.txt (local, gitignored).
// public base re-read every tick: ERUS_BASE env or server/base-url.txt, so a
// tunnel that comes up later just starts appearing in links and embeds.
// netlify site (ERUS_SITE / site-url.txt): posted links point there and carry
// the relay origin as a signed ?r= param — the edge fn checks the signature.
const WEBHOOK = process.env.ERUS_WEBHOOK || readConf('webhook.txt');
const base = () => (process.env.ERUS_BASE || readConf('base-url.txt')).replace(/\/+$/, '');
const site = () => (process.env.ERUS_SITE || readConf('site-url.txt')).replace(/\/+$/, '');
const rsig = r =>
  crypto.createHmac('sha256', SECRET).update('erus-relay|' + r).digest('base64url').slice(0, 22);

const LAN = (() => {  // first real IPv4 — phones on the same wifi use this
  try { const n = require('os').networkInterfaces();
    for (const k in n) for (const i of n[k] || [])
      if (i.family === 'IPv4' && !i.internal && !i.address.startsWith('192.168.231') && !i.address.startsWith('172.'))
        return i.address;
  } catch {}
  return null;
})();

function notify(localUrl) {
  if (!WEBHOOK) return;
  const B = base(), S = site();
  let link;
  if (S) {
    const gh = /\.github\.io$/.test(new URL(S).hostname);
    const R = B && B.replace(/^http/, 'ws');
    if (gh) {                            // pure static host: token+relay in query
      link = `${S}/?d=${tok(bucket())}`;
      if (R) link += `&r=${encodeURIComponent(R)}`;
    } else {                             // edge-gated host: /x/ path + signed relay
      link = `${S}${doorPath()}/`;
      if (R) link += `?r=${encodeURIComponent(R)}&rs=${rsig(R)}`;
    }
  } else link = B ? `${B}${doorPath()}/` : localUrl;
  const embed = {
    title: 'ENCRYPTED R US — new door',
    description: `[open channel](${link})`,
    color: 0x59ffa0,
    timestamp: new Date().toISOString(),
    footer: { text: `rotates every ${Math.round(DOOR_TTL / 60000)}m · stale links dead ~${Math.round((ENTRY_GRACE + 1) * DOOR_TTL / 60000)}m out` },
  };
  const imgHost = S || B;
  if (imgHost) embed.thumbnail = { url: `${imgHost}/i/door.png` };
  fetch(WEBHOOK, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: 'ENCRYPTED R US', embeds: [embed], flags: 4096,   // silent push
    }),
    signal: AbortSignal.timeout(8000),
  }).catch(() => {});
}

let lastBucket = -1;
setInterval(() => {
  const b = bucket();
  if (b === lastBucket) return;
  lastBucket = b;
  const p = doorPath();
  const url = `http://127.0.0.1:${PORT}${p}/`;
  try { fs.writeFileSync(path.join(__dirname, `current-door-${PORT}.txt`), url); } catch {}
  console.log(`door  ${url}   (dies in ~${Math.round((ENTRY_GRACE + 1) * DOOR_TTL / 60000) || 1}m)`);
  if (LAN) console.log(`lan   http://${LAN}:${PORT}${p}/`);
  const B = base(), S = site();
  if (B) console.log(`pub   ${B}${p}/`);
  if (S) {
    const gh = /\.github\.io$/.test(new URL(S).hostname);
    const R = B && B.replace(/^http/, 'ws');
    console.log(gh
      ? `net   ${S}/?d=${tok(b)}${R ? `&r=${encodeURIComponent(R)}` : ''}`
      : `net   ${S}${p}/${R ? `?r=${encodeURIComponent(R)}&rs=${rsig(R)}` : ''}`);
  }
  notify(url);
}, 250).unref();
// -------------------------------------------------------------------------

// ---- door art: a padlock PNG drawn at boot, served ungated ---------------
// (it's the only public asset - a logo reveals nothing; Discord needs a
//  public URL to render the embed thumbnail anyway)
function crc32(buf) {
  const t = (crc32.t ||= (() => { const a = []; for (let n = 0; n < 256; n++) {
    let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
    a[n] = c >>> 0; } return a; })());
  let c = ~0;
  for (const b of buf) c = t[(c ^ b) & 255] ^ (c >>> 8);
  return ~c >>> 0;
}
function pngEncode(w, h, rgb) {
  const zlib = require('zlib');
  const raw = Buffer.alloc((w * 3 + 1) * h);
  for (let y = 0; y < h; y++) {
    raw[y * (w * 3 + 1)] = 0;
    Buffer.from(rgb.buffer, y * w * 3, w * 3).copy(raw, y * (w * 3 + 1) + 1);
  }
  const ch = (type, data) => {
    const b = Buffer.alloc(12 + data.length);
    b.writeUInt32BE(data.length, 0); b.write(type, 4, 'ascii');
    Buffer.from(data).copy(b, 8);
    b.writeUInt32BE(crc32(b.subarray(4, 8 + data.length)), 8 + data.length);
    return b;
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; ihdr[9] = 2;                                    // 8-bit RGB
  return Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'),
    ch('IHDR', ihdr), ch('IDAT', zlib.deflateSync(raw, { level: 9 })), ch('IEND', Buffer.alloc(0))]);
}
function drawDoorArt() {
  const W = 128, H = 128, px = new Uint8Array(W * H * 3);
  const bg = [6, 8, 7], phos = [89, 255, 160], phosDim = [42, 143, 92], dark = [10, 20, 14];
  const put = (x, y, c) => { if (x < 0 || y < 0 || x >= W || y >= H) return;
    const i = (y * W + x) * 3; px[i] = c[0]; px[i + 1] = c[1]; px[i + 2] = c[2]; };
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) put(x, y, bg);
  for (let y = 0; y < H; y++) if (y % 4 === 0)                // scanlines
    for (let x = 0; x < W; x++) { const i = (y * W + x) * 3;
      px[i] *= .8; px[i + 1] *= .8; px[i + 2] *= .8; }
  const ring = (x, y) => {                                    // shackle
    const d = Math.hypot(x - 64, y - 58);
    return y < 66 && d > 26 && d < 40;
  };
  for (let y = 0; y < 78; y++) for (let x = 0; x < W; x++) if (ring(x, y)) put(x, y, phos);
  for (let y = 72; y < 114; y++) for (let x = 34; x < 94; x++) {
    const r = (x - 34 < 4 || x > 89) || (y - 72 < 4 || y > 109);   // body edge
    put(x, y, r ? phos : phosDim);
  }
  for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {       // keyhole
    const i = (y * W + x) * 3;
    if (Math.hypot(x - 64, y - 92) < 8 || (Math.abs(x - 64) < 5 && y >= 94 && y < 106))
      { px[i] = dark[0]; px[i + 1] = dark[1]; px[i + 2] = dark[2]; }
  }
  [[2,2],[W-8,2],[2,H-8],[W-8,H-8]].forEach(([x0,y0]) =>          // corner ticks
    { for (let i = 0; i < 6; i++) { put(x0 + (x0 > 60 ? i : -i), y0, phosDim);
      put(x0, y0 + (y0 > 60 ? i : -i), phosDim); } });
  return pngEncode(W, H, px);
}
const DOOR_PNG = drawDoorArt();
// -------------------------------------------------------------------------
const MAX_MSG = 512 * 1024;       // hard cap per frame (room for sealed images)
const BACKLOG_MAX = 120;          // envelopes kept per room, RAM only
const BACKLOG_TTL = 15 * 60e3;    // ms
const RATE_MAX = 25;              // pubs per window per connection
const RATE_WIN = 10e3;

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon',
  '.key': 'application/octet-stream', '.md': 'text/plain; charset=utf-8',
};

const SEC_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; " +
    "connect-src 'self' ws: wss:; font-src 'self'; object-src 'none'; " +
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
  'Cache-Control': 'no-store',
};

const server = http.createServer((req, res) => {
  let p;
  try { p = decodeURIComponent((req.url || '/').split('?')[0]); }
  catch { res.writeHead(400); return res.end(); }

  // the one ungated asset — a logo; everything else needs a fresh token
  if (p === '/i/door.png') {
    res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=300' });
    return res.end(DOOR_PNG);
  }

  // rotating door: everything without a fresh token is a dead end
  const m = p.match(/^\/x\/([\w-]{16})(\/.*)?$/);
  if (!m || !validTok(m[1], ENTRY_GRACE)) { res.writeHead(404); return res.end(); }
  p = m[2] || '/index.html';
  if (p === '/') p = '/index.html';
  const file = path.normalize(path.join(ROOT, p));
  if (!file.startsWith(ROOT) || file.startsWith(__dirname)) {
    res.writeHead(403); return res.end();
  }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, Object.assign(
      { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' },
      SEC_HEADERS));
    res.end(data);
  });
});

// ---------- relay state (RAM only, evaporates on restart) ----------
const rooms = new Map();          // tag -> Set<ws>
const backlog = new Map();        // tag -> [{ts, env}]
const lastAnnounce = new Map();   // tag -> Map<fp, env>  (clients verify sigs)

const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_MSG });

// WS entry needs a door token too, but with a long grace — a dropped
// connection must be able to rejoin even though the link it came in on died.
server.on('upgrade', (req, sock, head) => {
  let u;
  try { u = new URL(req.url, 'http://x'); } catch { return sock.destroy(); }
  if (u.pathname !== '/ws' || !validTok(u.searchParams.get('k') || '', WS_GRACE))
    return sock.destroy();
  wss.handleUpgrade(req, sock, head, ws => wss.emit('connection', ws, req));
});

wss.on('connection', ws => {
  ws._rooms = new Set();
  ws._fp = null;
  ws._tokens = RATE_MAX;
  ws._win = Date.now();

  ws.on('message', raw => {
    if (raw.length > MAX_MSG) return ws.close();
    let m; try { m = JSON.parse(raw); } catch { return; }

    if (m.op === 'sub' && Array.isArray(m.rooms)) {
      for (const tag of m.rooms.slice(0, 64)) {
        if (typeof tag !== 'string' || tag.length > 64) continue;
        if (!rooms.has(tag)) { rooms.set(tag, new Set()); lastAnnounce.set(tag, new Map()); }
        rooms.get(tag).add(ws); ws._rooms.add(tag);
        // deliver backlog + known presence so the joiner can verify peers
        const members = [...(lastAnnounce.get(tag) || new Map()).values()];
        ws.send(JSON.stringify({ op: 'roster', room: tag, members }));
        for (const b of (backlog.get(tag) || []))
          ws.send(JSON.stringify({ op: 'env', room: tag, env: b.env }));
      }
    } else if (m.op === 'unsub' && Array.isArray(m.rooms)) {
      for (const tag of m.rooms) {
        (rooms.get(tag) || new Set()).delete(ws);
        ws._rooms.delete(tag);
      }
    } else if (m.op === 'pub' && typeof m.room === 'string' && m.env) {
      // token bucket — keeps one loud peer from melting the pipe
      const now = Date.now();
      if (now - ws._win > RATE_WIN) { ws._win = now; ws._tokens = RATE_MAX; }
      if (--ws._tokens < 0) return;
      const tag = m.room;
      if (!rooms.has(tag) || !ws._rooms.has(tag)) return;
      const env = m.env;
      if (env.k === 'a') {                        // presence: remember latest per fp
        lastAnnounce.get(tag).set(env.fp, env);
        if (env.to === undefined) ws._fp = env.fp;
      }
      const q = backlog.get(tag) || backlog.set(tag, []).get(tag);
      q.push({ ts: now, env });
      while (q.length && (q.length > BACKLOG_MAX || now - q[0].ts > BACKLOG_TTL)) q.shift();
      const frame = JSON.stringify({ op: 'env', room: tag, env });
      for (const peer of rooms.get(tag))
        if (peer !== ws && peer.readyState === 1) peer.send(frame);
    }
  });

  ws.on('close', () => {
    for (const tag of ws._rooms) {
      const set = rooms.get(tag);
      if (set) { set.delete(ws); if (!set.size) { rooms.delete(tag); lastAnnounce.delete(tag); } }
    }
  });
});

// prune expired backlog so RAM doesn't grow on dead rooms
setInterval(() => {
  const now = Date.now();
  for (const [tag, q] of backlog)
    while (q.length && now - q[0].ts > BACKLOG_TTL) q.shift();
}, 60e3).unref();

server.listen(PORT, () => {
  console.log(`erus relay  :${PORT}  (stateless, no logs, nothing on disk)`);
});
