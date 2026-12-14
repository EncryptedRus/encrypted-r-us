/* ENCRYPTED R US — netlify edge door.
 * Same rotating-door scheme as server/server.js, same secret, same tokens:
 * the site only exists at /x/<token>/ where token = HMAC(ERUS_SECRET,
 * timebucket). Everything else is a 404. ?r=<wss relay>&rs=<sig> carries the
 * relay origin — rs is HMAC-checked so links can't be re-pointed at a
 * hostile relay by tampering.
 *
 * TTL/GRACE must match the relay's ERUS_DOOR_TTL / ERUS_ENTRY_GRACE.
 */
const TTL   = 600 * 1000;   // 10 min — == ERUS_DOOR_TTL on the relay
const GRACE = 1;            //        == ERUS_ENTRY_GRACE
const SECRET_HEX = Deno.env.get('ERUS_SECRET') || '';

const enc = new TextEncoder();
const b64url = buf =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const hexBytes = h =>
  new Uint8Array((h.match(/../g) || []).map(x => parseInt(x, 16)));

let _key;
const key = () =>
  (_key ||= crypto.subtle.importKey(
    'raw', hexBytes(SECRET_HEX), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']));

const hmac = async s => b64url(await crypto.subtle.sign('HMAC', await key(), enc.encode(s)));
const tok = async b => (await hmac('erus-door|' + b)).slice(0, 16);
const validTok = async t => {
  const b = Math.floor(Date.now() / TTL);
  for (let i = 0; i <= GRACE; i++) if (t === await tok(b - i)) return true;
  return false;
};
const validRs = async (r, s) =>
  !!s && s === (await hmac('erus-relay|' + r)).slice(0, 22);

const SEC = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; " +
    "connect-src 'self' ws: wss:; font-src 'self'; object-src 'none'; " +
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
  'Cache-Control': 'no-store',
};
const withSec = res => {
  const h = new Headers(res.headers);
  for (const k in SEC) h.set(k, SEC[k]);
  return new Response(res.body, { status: res.status, headers: h });
};
const dead = () => new Response('not found', { status: 404 });

// real files under site/ that the door may serve — nothing else exists
const ALLOW = /^\/(index\.html|css\/[\w.-]+|js\/[\w.-]+|i\/[\w.-]+)$/;

export default async (req, context) => {
  if (!SECRET_HEX) return dead();                 // misconfigured: serve nothing
  const u = new URL(req.url);
  let p;
  try { p = decodeURIComponent(u.pathname); }
  catch { return new Response('', { status: 400 }); }

  if (p.startsWith('/i/'))                        // logo — the only ungated asset
    return withSec(await context.next());

  const m = p.match(/^\/x\/([\w-]{16})(\/.*)?$/);
  if (!m || !(await validTok(m[1]))) return dead();

  const r = u.searchParams.get('r');              // relay origin must be signed
  if (r !== null && !(await validRs(r, u.searchParams.get('rs')))) return dead();

  const target = m[2] && m[2] !== '/' ? m[2] : '/index.html';
  if (target.includes('..') || !ALLOW.test(target)) return dead();

  return withSec(await context.rewrite(target));
};

export const config = { path: '/*' };
