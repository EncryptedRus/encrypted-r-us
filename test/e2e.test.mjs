// ENCRYPTED R US — end-to-end test: real relay + two real protocol clients.
// node test/e2e.test.mjs   (spawns server.js itself)
import { createRequire } from 'module';
import { spawn } from 'child_process';
import { fileURLToPath } from 'url';
import { join } from 'path';
const require = createRequire(import.meta.url);
const srvRequire = createRequire(new URL('../server/package.json', import.meta.url));
const C = require('../site/js/crypto.js');
const P = require('../site/js/protocol.js');
const WS = srvRequire('ws');

const PORT = 18787;
let url = `ws://127.0.0.1:${PORT}/ws`;
let pass = 0, fail = 0;
const ok = (c, n) => { c ? pass++ : (fail++, console.error('FAIL', n)); };
const sleep = ms => new Promise(r => setTimeout(r, ms));

const root = join(fileURLToPath(import.meta.url), '..', '..');
const srv = spawn(process.execPath, ['server/server.js', '--port', String(PORT)], { cwd: root });
await sleep(800);
// pull the current door token the way a real browser session would have one
const door = require('fs').readFileSync(
  join(root, 'server', `current-door-${PORT}.txt`), 'utf8');
const tok = door.match(/\/x\/([\w-]{16})\//)[1];
url += `?k=${tok}`;

async function makeIdentity(name) {
  const dh = await C.genDH(), sg = await C.genSign();
  const dhPubJwk = await C.exportJwk(dh.publicKey);
  const fpFull = await C.fingerprint(dhPubJwk);
  return { name, dhPriv: dh.privateKey, dhPub: dh.publicKey,
    signPriv: sg.privateKey, signPub: sg.publicKey,
    dhPubJwk, signPubJwk: await C.exportJwk(sg.publicKey),
    fpFull, fpShort: fpFull.slice(0, 8) };
}

function client() {
  const ws = new WS(url);
  const c = { ws, envs: [], rosters: {}, open: new Promise(r => ws.on('open', r)) };
  ws.on('message', d => {
    const m = JSON.parse(d);
    if (m.op === 'env') c.envs.push({ room: m.room, env: m.env });
    if (m.op === 'roster') (c.rosters[m.room] = c.rosters[m.room] || []).push(...m.members);
  });
  c.sub = t => ws.send(JSON.stringify({ op: 'sub', rooms: [t] }));
  c.pub = (t, env) => ws.send(JSON.stringify({ op: 'pub', room: t, env }));
  return c;
}

// --- scenario: alice makes a room, bob joins with the code, they chat, then DM ---
const alice = await makeIdentity('alice');
const bob = await makeIdentity('bob');
const ca = client(), cb = client();
await Promise.all([ca.open, cb.open]);

const inv = P.newInvite();
const roomA = await P.roomFromSecret(inv.secret, 'ops');
const roomB = await P.roomFromSecret(inv.secret, 'ops');
ca.sub(roomA.tag);
await sleep(150);
ca.pub(roomA.tag, await P.makeAnnounce(alice, 'alice'));
await sleep(150);

cb.sub(roomB.tag);                                    // bob joins later
await sleep(300);

// bob should have alice's announce via relay roster/cache
const anns = cb.rosters[roomB.tag] || [];
const va = anns.length ? await P.verifyAnnounce(anns[0]) : null;
ok(va && va.fpShort === alice.fpShort, 'late joiner receives cached announce');
const peersB = new Map(va ? [[va.fpShort, va]] : []);

cb.pub(roomB.tag, await P.makeAnnounce(bob, 'bob'));
await sleep(200);

// alice receives bob's announce live
const aEnv = ca.envs.find(x => x.env.k === 'a' && x.env.fp === bob.fpShort);
const vaB = aEnv ? await P.verifyAnnounce(aEnv.env) : null;
ok(vaB && vaB.fpShort === bob.fpShort, 'live announce verified');

// alice -> room
ca.pub(roomA.tag, await P.roomSeal(roomA, alice, 'alice', 'channel is green'));
await sleep(250);
const bGot = cb.envs.find(x => x.env.k === 'r');
const m1 = bGot && await P.roomOpen(roomB, bGot.env, peersB);
ok(m1 && m1.text === 'channel is green', 'room message over real relay');
// relay only ever saw the tag + ciphertext — assert the wire had no plaintext
ok(!JSON.stringify(bGot?.env).includes('channel is green'), 'relay never sees plaintext');

// bob -> alice DM through alice's inbox tag
const inboxA = C.b64e(await C.hkdf(C.utf8(C.canonPub(alice.dhPubJwk)), C.utf8('erus-inbox-v1'), 'tag', 16));
ca.sub(inboxA);                                       // alice listens on her inbox
await sleep(150);
const stB = P.dmNew(), stA = P.dmNew();
cb.sub(inboxA);                                       // sender must join the tag to publish
await sleep(150);
cb.pub(inboxA, await P.dmSend(stB, bob, alice.fpShort, alice.dhPub, 'psst. direct.'));
await sleep(250);
const dmEnv = ca.envs.find(x => x.env.k === 'd' && x.env.to === alice.fpShort);
const peerB4A = { sgPub: await C.importSignPub(bob.signPubJwk), dhPub: bob.dhPub, dhJwk: bob.dhPubJwk };
const dm = dmEnv && await P.dmRecv(stA, alice, dmEnv.env, peerB4A);
ok(dm && dm.text === 'psst. direct.', 'dm over real relay, ratcheted');

// eavesdropper subscribed to same room: gets ciphertext + roster, still reads nothing
const eve = client(); await eve.open; eve.sub(roomA.tag);
await sleep(400);
const eveEnv = eve.envs.filter(x => x.env.k === 'r').pop();
const evePeers = new Map();
for (const a of (eve.rosters[roomA.tag] || [])) {
  const p = await P.verifyAnnounce(a); if (p) evePeers.set(p.fpShort, p);
}
const roomEvil = await P.roomFromSecret(C.rand(32), 'x');
ok(eveEnv && evePeers.size > 0, 'scraper receives envelopes + roster (by design)');
ok((await P.roomOpen(roomEvil, eveEnv.env, evePeers)) === null,
  'scraper without the room key reads nothing');

ca.ws.close(); cb.ws.close(); eve.ws.close(); srv.kill();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
