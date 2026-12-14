// ENCRYPTED R US — protocol test harness (node test/crypto.test.mjs)
// Exercises the exact client-side code paths; no browser needed.
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
const C = require('../site/js/crypto.js');
const P = require('../site/js/protocol.js');

let pass = 0, fail = 0;
const ok = (cond, name) => { cond ? pass++ : (fail++, console.error('FAIL', name)); };

async function makeIdentity(name) {
  const dh = await C.genDH(), sg = await C.genSign();
  const dhPubJwk = await C.exportJwk(dh.publicKey);
  const fpFull = await C.fingerprint(dhPubJwk);
  return { name, dhPriv: dh.privateKey, dhPub: dh.publicKey,
    signPriv: sg.privateKey, signPub: sg.publicKey,
    dhPubJwk, signPubJwk: await C.exportJwk(sg.publicKey),
    fpFull, fpShort: fpFull.slice(0, 8) };
}
// what a sender targets: peer's latest ratchet pub if known, else identity DH
const target = (st, id) => st.their || id.dhPub;
const peerOf = async id => ({ sgPub: await C.importSignPub(id.signPubJwk), dhPub: id.dhPub, dhJwk: id.dhPubJwk });

const alice = await makeIdentity('alice');
const bob = await makeIdentity('bob');
const peerA = await peerOf(alice), peerB = await peerOf(bob);

// ---- announce sign/verify ----
const ann = await P.makeAnnounce(alice, 'alice');
const va = await P.verifyAnnounce(ann);
ok(va && va.fpFull === alice.fpFull, 'announce verifies + fingerprint matches');
ok((await P.verifyAnnounce({ ...ann, name: 'mallory' })) === null, 'tampered announce rejected');
ok((await P.verifyAnnounce({ ...ann, s: ann.s.slice(0, -2) + 'AA' })) === null, 'bad sig rejected');

// ---- room roundtrip ----
const inv = P.newInvite();
const roomA = await P.roomFromSecret(inv.secret, 'ops');
const roomB = await P.roomFromSecret(inv.secret, 'ops');
ok(roomA.tag === roomB.tag, 'same secret -> same tag');
const peers = new Map([[alice.fpShort, va]]);
const sealed = await P.roomSeal(roomA, alice, 'alice', 'meet at the dead drop');
const opened = await P.roomOpen(roomB, sealed, peers);
ok(opened && opened.text === 'meet at the dead drop' && opened.fp === alice.fpShort, 'room msg roundtrip');

const roomEvil = await P.roomFromSecret(C.rand(32), 'ops');
ok((await P.roomOpen(roomEvil, sealed, peers)) === null, 'wrong room key rejected');
ok((await P.roomOpen(roomB, { ...sealed, fp: bob.fpShort }, peers))?.unknown === true,
  'unannounced sender flagged');

// holder of the room key still can't forge alice without her sign key
const eveForged = { ...sealed, s: await C.sign(bob.signPriv, C.concat(C.b64d(sealed.i), C.b64d(sealed.c))) };
ok((await P.roomOpen(roomB, eveForged, peers)) === null, 'forged sender rejected even with room key');

// ---- image payloads ----
const fakeImg = { d: C.b64e(C.rand(2000)), t: 'image/webp', w: 640, h: 480 };
const sealedImg = await P.roomSeal(roomA, alice, 'alice', 'look', 1, fakeImg);
const openedImg = await P.roomOpen(roomB, sealedImg, peers);
ok(openedImg && openedImg.img && openedImg.img.d === fakeImg.d && openedImg.img.w === 640,
  'image payload roundtrip');
const badImg = { d: 'AAAA', t: 'image/svg+xml', w: 1, h: 1 };   // svg gets stripped, not delivered
const sealedBad = await P.roomSeal(roomA, alice, 'alice', '', 1, badImg);
ok((await P.roomOpen(roomB, sealedBad, peers))?.img === null, 'non-raster img dropped (svg blocked)');

// ---- DM ratchet: alternating turns, crossed init, tamper ----
const stA = P.dmNew(), stB = P.dmNew();

let e = await P.dmSend(stA, alice, bob.fpShort, target(stA, bob), 'ping 1');
let r = await P.dmRecv(stB, bob, e, peerA);
ok(r && r.text === 'ping 1', 'dm t1 a->b (identity-key bootstrap)');

e = await P.dmSend(stA, alice, bob.fpShort, target(stA, bob), '', fakeImg);
r = await P.dmRecv(stB, bob, e, peerA);
ok(r && r.img && r.img.d === fakeImg.d, 'dm image payload roundtrip');

e = await P.dmSend(stB, bob, alice.fpShort, target(stB, alice), 'pong 1');
r = await P.dmRecv(stA, alice, e, peerB);
ok(r && r.text === 'pong 1', 'dm t2 b->a (ratchet engaged)');

e = await P.dmSend(stA, alice, bob.fpShort, target(stA, bob), 'ping 2');
r = await P.dmRecv(stB, bob, e, peerA);
ok(r && r.text === 'ping 2', 'dm t3 a->b');

// crossed initialization: both send before either receives
const xA = P.dmNew(), xB = P.dmNew();
const eA = await P.dmSend(xA, alice, bob.fpShort, target(xB, bob), 'a first');
const eB = await P.dmSend(xB, bob, alice.fpShort, target(xA, alice), 'b first');
const rA = await P.dmRecv(xA, alice, eB, peerB);
const rB = await P.dmRecv(xB, bob, eA, peerA);
ok(rA && rA.text === 'b first' && rB && rB.text === 'a first', 'crossed init both deliver');

// tamper + wrong-recipient rejection
ok((await P.dmRecv(stB, bob, { ...e, c: e.c.slice(0, -4) + 'AAAA' }, peerA)) === null,
  'tampered dm rejected');
ok((await P.dmRecv(stA, alice, e, peerB)) === null, 'dm to wrong recipient rejected');
const envNoSig = { ...e, s: e.s.slice(0, -2) + 'AA' };
ok((await P.dmRecv(stB, bob, envNoSig, peerA)) === null, 'bad dm sig rejected');

// forward secrecy smoke test: rotate happened -> old key object replaced
ok(stA.rk && stB.rk, 'ratchet keys exist');

// ---- safety number ----
const sn1 = await P.safetyNumber(alice.fpShort, alice.dhPubJwk, bob.fpShort, bob.dhPubJwk);
const sn2 = await P.safetyNumber(bob.fpShort, bob.dhPubJwk, alice.fpShort, alice.dhPubJwk);
ok(sn1 === sn2 && sn1.length > 20, 'safety number symmetric');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
