// ENCRYPTED R US — secure-room protocol test (owner gate, grants, kicks)
// node test/secure-room.test.mjs
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
const C = require('../site/js/crypto.js');
const P = require('../site/js/protocol.js');

let pass = 0, fail = 0;
const ok = (c, n) => { c ? pass++ : (fail++, console.error('FAIL', n)); };

async function makeIdentity(name) {
  const dh = await C.genDH(), sg = await C.genSign();
  const dhPubJwk = await C.exportJwk(dh.publicKey);
  const fpFull = await C.fingerprint(dhPubJwk);
  return { name, dhPriv: dh.privateKey, dhPub: dh.publicKey,
    signPriv: sg.privateKey, signPub: sg.publicKey,
    dhPubJwk, signPubJwk: await C.exportJwk(sg.publicKey),
    fpFull, fpShort: fpFull.slice(0, 8) };
}
const toPeer = async a => {
  const ann = await P.makeAnnounce(a, a.name);
  return P.verifyAnnounce(ann);          // what members learn about each other
};

const owner = await makeIdentity('op');
const mia = await makeIdentity('mia');
const zed = await makeIdentity('zed');
const ownerPeer = await toPeer(owner);
const miaPeer = await toPeer(mia);
const zedPeer = await toPeer(zed);

// --- room creation ---
const inv = P.newInvite();
const lobby = await P.roomFromSecret(inv.secret, 'ops');
const inviteCode = `erus1.ops.${inv.code}.${owner.fpShort}`;   // fp pins the admin

// member parses the invite
const parts = inviteCode.match(/^erus1\.([^.]*)\.([\w-]+)(?:\.([A-Z2-7]{8}))?$/);
ok(parts[3] === owner.fpShort, 'invite carries owner fingerprint');
const memberLobby = await P.roomFromSecret(C.b64d(parts[2]), 'ops');
ok(memberLobby.tag === lobby.tag, 'member derives same lobby');

// --- epoch-1 content key known only to owner ---
const ck1 = C.rand(32);
const content1 = await P.contentFromCk(ck1);
ok(content1.tag !== lobby.tag, 'content tag differs from lobby tag');

// member knocks -> owner admits -> grant
const grant = await P.makeGrant(owner, mia.fpShort, miaPeer.dhPub, ck1, 1);
const g = await P.openGrant(mia, grant, ownerPeer);
ok(g && g.epoch === 1 && C.b64e(g.ck) === C.b64e(ck1), 'member opens grant, gets ck+epoch');

// forged grant (zed pretending to be owner) — rejected on fp check
const forged = await P.makeGrant(zed, mia.fpShort, miaPeer.dhPub, C.rand(32), 1);
ok((await P.openGrant(mia, forged, ownerPeer)) === null, 'forged grant rejected');
// grant addressed to someone else — rejected
ok((await P.openGrant(zed, grant, ownerPeer)) === null, 'grant to other fp rejected');

// --- content chat under epoch key ---
const peers = new Map([[mia.fpShort, miaPeer], [zed.fpShort, zedPeer], [owner.fpShort, ownerPeer]]);
const sealed = await P.roomSeal(content1, mia, 'mia', 'first light', 1);
ok((await P.roomOpen(content1, sealed, peers))?.text === 'first light', 'content msg opens for member');
// zed holds lobby only — never granted — can't read
ok((await P.roomOpen(memberLobby, sealed, peers)) === null, 'lobby key cannot open content msg');
const zedContent = await P.contentFromCk(C.rand(32));
ok((await P.roomOpen(zedContent, sealed, peers)) === null, 'unguessed ck reads nothing');

// --- kick: epoch 2, new ck granted to survivors only ---
const ck2 = C.rand(32);
const kick = await P.makeKick(owner, mia.fpShort, 2);
ok(await P.verifyKick(kick, ownerPeer), 'kick verifies against owner sig');
ok(!(await P.verifyKick(kick, zedPeer)), 'kick rejects non-owner sig');
ok(!(await P.verifyKick(await P.makeKick(zed, mia.fpShort, 2), ownerPeer)), 'forged kick rejected');

const content2 = await P.contentFromCk(ck2);
const g2 = await P.makeGrant(owner, zed.fpShort, zedPeer.dhPub, ck2, 2);   // zed survives
ok((await P.openGrant(zed, g2, ownerPeer))?.epoch === 2, 'survivor gets epoch-2 ck');
ok((await P.openGrant(mia, g2, ownerPeer)) === null, 'kicked member cannot open other grant');

const post = await P.roomSeal(content2, zed, 'zed', 'post-kick traffic', 2);
ok((await P.roomOpen(content2, post, peers))?.text === 'post-kick traffic', 'survivor reads epoch 2');
ok((await P.roomOpen(content1, post, peers)) === null,
  'kicked member cannot read post-kick msgs with old ck');

// --- meta broadcast auth ---
const meta = await P.makeMeta(owner, [owner.fpShort, zed.fpShort], [mia.fpShort], 2);
ok((await P.verifyMeta(meta, ownerPeer))?.ep === 2, 'meta verifies');
ok((await P.verifyMeta(meta, miaPeer)) === null, 'meta rejects non-owner signer');
const metaForged = await P.makeMeta(zed, [zed.fpShort], [], 9);
ok((await P.verifyMeta(metaForged, ownerPeer)) === null, 'forged meta rejected');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
