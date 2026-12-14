/* ENCRYPTED R US — wire protocol.
 * Envelopes are JSON; every binary field is base64url. The relay forwards
 * envelopes opaquely — it never holds keys and never sees a room name,
 * a display name, or a plaintext body.
 *
 * Envelope kinds:
 *   a — signed presence announce  {k,v,fp,name,dh,sg,ts,s}
 *   r — room message              {k,fp,i,c,s}        (AES-GCM under room key, ECDSA-signed)
 *   d — direct message            {k,to,fp,e,i,c,s}   (ratcheted ECDH -> AES-GCM)
 *   x — control (ping, ack req)   {k,op}
 */
(function (root) {
  'use strict';
  const C = typeof module !== 'undefined' ? require('./crypto.js') : root.ERUS;

  const canon = o => C.utf8(JSON.stringify(o));

  // ---------- presence ----------

  async function makeAnnounce(id, name) {
    const p = { k: 'a', v: 1, name, fp: id.fpShort,
      dh: id.dhPubJwk, sg: id.signPubJwk, ts: Date.now() };
    p.s = await C.sign(id.signPriv, canon({ k: p.k, v: p.v, name: p.name,
      fp: p.fp, dh: p.dh, sg: p.sg, ts: p.ts }));
    return p;
  }

  // returns {fpShort,name,dhJwk,sgJwk,dhPub,sgPub} or null if forged/malformed
  async function verifyAnnounce(p) {
    try {
      if (!p || p.k !== 'a' || p.v !== 1 || typeof p.name !== 'string') return null;
      if (p.name.length > 48 || Math.abs(Date.now() - p.ts) > 6 * 3600e3) return null;
      const sgPub = await C.importSignPub(p.sg);
      const ok = await C.verify(sgPub, p.s, canon({ k: p.k, v: p.v, name: p.name,
        fp: p.fp, dh: p.dh, sg: p.sg, ts: p.ts }));
      if (!ok) return null;
      const fp = await C.fingerprint(p.dh);
      if (fp.slice(0, 8) !== p.fp) return null;      // claimed fp must match keys
      return { fpShort: p.fp, fpFull: fp, name: p.name.slice(0, 48),
        dhJwk: p.dh, sgJwk: p.sg, dhPub: await C.importDhPub(p.dh), sgPub };
    } catch { return null; }
  }

  // ---------- room messages ----------

  // Room secret -> AES key + public tag. The tag is what the relay sees;
  // it's an HMAC-domain-separated hash so the relay can't enumerate rooms.
  async function roomFromSecret(secretBytes, label) {
    const key = await C.hkdfAesKey(secretBytes, C.utf8('erus-room-v1'), 'key');
    const tagBytes = await C.hkdf(secretBytes, C.utf8('erus-room-v1'), 'tag', 16);
    return { key, tag: C.b64e(tagBytes), label: label || '' };
  }

  function newInvite() {
    const secret = C.rand(32);
    return { secret, code: C.b64e(secret) };   // lives in URL fragment only
  }

  const IMG_B64_MAX = 650000;                       // ~480KB sealed budget

  const validImg = im => im && typeof im.d === 'string' &&
    /^[\w+/=-]{1,650000}$/.test(im.d) &&
    /^image\/(jpeg|png|webp|gif)$/.test(im.t) &&
    Number.isInteger(im.w) && im.w > 0 && im.w < 4096 &&
    Number.isInteger(im.h) && im.h > 0 && im.h < 4096 ? im : null;

  async function roomSeal(room, id, name, text, epoch, img) {
    const mid = C.b64e(C.rand(9));
    const body = { m: text, n: name, f: id.fpShort, i: mid };
    if (img) body.im = img;
    const inner = C.utf8(JSON.stringify(body));
    const { iv, ct } = await C.aesEnc(room.key, inner, C.utf8(room.tag));
    const s = await C.sign(id.signPriv, C.concat(C.b64d(iv), C.b64d(ct)));
    const env = { k: 'r', fp: id.fpShort, i: iv, c: ct, s };
    if (epoch !== undefined) env.ep = epoch;
    return env;
  }

  // -> {mid,name,fp,text} or null
  async function roomOpen(room, env, peers) {
    try {
      if (env.k !== 'r') return null;
      const peer = peers && peers.get(env.fp);
      if (!peer) return { unknown: true };              // sender not announced yet
      const ok = await C.verify(peer.sgPub, env.s, C.concat(C.b64d(env.i), C.b64d(env.c)));
      if (!ok) return null;
      const pt = await C.aesDec(room.key, env.i, env.c, C.utf8(room.tag));
      const m = JSON.parse(C.fromUtf8(pt));
      if (m.f !== env.fp || typeof m.m !== 'string' || m.m.length > 8000) return null;
      return { mid: m.i, name: m.n, fp: env.fp, text: m.m, ep: env.ep,
        img: m.im ? validImg(m.im) : null };
    } catch { return null; }
  }

  // ---------- DM ratchet (ping-pong DH) ----------

  // Per-peer session: we keep our current ratchet keypair + their latest ratchet
  // pub. When theirs changes we generate a fresh pair and forget the old private
  // key, so stolen device keys can't open earlier traffic.
  function dmNew() { return { rk: null, their: null, theirJwk: null }; }

  async function dmSecret(fpA, fpB, dhBytes) {
    const [lo, hi] = [fpA, fpB].sort();
    return C.hkdfAesKey(dhBytes, C.utf8(`erus-dm-v1|${lo}|${hi}`), 'msg');
  }

  async function dmSend(st, id, peerFp, peerDhPub, text, img) {
    if (!st.rk) { st.rk = await C.genDH(); }
    const sec = await dmSecret(id.fpShort, peerFp, await C.ecdh(st.rk.privateKey, peerDhPub));
    const mid = C.b64e(C.rand(9));
    const body = { m: text, n: id.name, f: id.fpShort, i: mid };
    if (img) body.im = img;
    const inner = C.utf8(JSON.stringify(body));
    const { iv, ct } = await C.aesEnc(sec, inner, C.utf8('dm'));
    const eJwk = await C.exportJwk(st.rk.publicKey);
    const aad = C.concat(C.utf8(peerFp), C.b64d(iv), C.b64d(ct));
    const s = await C.sign(id.signPriv, aad);
    return { k: 'd', to: peerFp, fp: id.fpShort, e: eJwk, i: iv, c: ct, s, _mid: mid };
  }

  // -> {mid,name,fp,text,rotated} or null
  async function dmRecv(st, id, env, peer) {
    try {
      if (env.k !== 'd' || env.to !== id.fpShort) return null;
      const ok = await C.verify(peer.sgPub, env.s,
        C.concat(C.utf8(id.fpShort), C.b64d(env.i), C.b64d(env.c)));
      if (!ok) return null;
      const theirJwk = env.e;
      const theirPub = await C.importDhPub(theirJwk);
      const changed = C.canonPub(theirJwk) !== st.theirJwk;
      // Decrypt candidates: our live ratchet key if the sender knew it, else
      // our identity key (first contact / crossed initializations). Old
      // ratchet privates are gone on purpose — that IS the forward secrecy.
      const cands = st.rk ? [st.rk.privateKey, id.dhPriv] : [id.dhPriv];
      let m = null;
      for (const p of cands) {
        try {
          const sec = await dmSecret(id.fpShort, env.fp, await C.ecdh(p, theirPub));
          const pt = await C.aesDec(sec, env.i, env.c, C.utf8('dm'));
          const o = JSON.parse(C.fromUtf8(pt));
          if (o.f === env.fp && typeof o.m === 'string' && o.m.length <= 8000) {
            if (o.im && !validImg(o.im)) continue;         // malformed payload
            m = o;
          }
          break;
        } catch { /* try next candidate */ }
      }
      if (!m) return null;
      st.their = theirPub; st.theirJwk = C.canonPub(theirJwk);
      if (changed || !st.rk) st.rk = await C.genDH();   // rotate, drop old private
      return { mid: m.i, name: m.n, fp: env.fp, text: m.m, img: m.im || null };
    } catch { return null; }
  }

  // ---------- secure rooms: owner, grants, kicks, epoch'd content ----------

  // Content key (CK) -> the channel actual chat lives on. Only members the
  // owner admitted ever see CK; lobby key (the invite) gets you the door only.
  async function contentFromCk(ck) {
    const key = await C.hkdfAesKey(ck, C.utf8('erus-content-v1'), 'key');
    const tagBytes = await C.hkdf(ck, C.utf8('erus-content-v1'), 'tag', 16);
    return { key, tag: C.b64e(tagBytes) };
  }

  // owner -> one member: CK wrapped with an ephemeral ECDH to THEIR dh key.
  // Verified against the owner's sign key pinned in the invite.
  async function makeGrant(id, toFp, toDhPub, ck, epoch) {
    const eph = await C.genDH();
    const [lo, hi] = [id.fpShort, toFp].sort();
    const sec = await C.hkdfAesKey(await C.ecdh(eph.privateKey, toDhPub),
      C.utf8(`erus-grant-v1|${lo}|${hi}`), 'ck');
    const { iv, ct } = await C.aesEnc(sec,
      C.utf8(JSON.stringify({ ck: C.b64e(ck), ep: epoch })), C.utf8('g'));
    const eJwk = await C.exportJwk(eph.publicKey);
    const s = await C.sign(id.signPriv,
      C.concat(C.utf8(`g|${toFp}|${epoch}`), C.b64d(iv), C.b64d(ct)));
    return { k: 'g', to: toFp, fp: id.fpShort, ep: epoch, e: eJwk, i: iv, c: ct, s };
  }

  // -> {ck, epoch} or null. owner: verified peer object w/ sgPub + fpShort.
  async function openGrant(id, env, owner) {
    try {
      if (env.k !== 'g' || env.to !== id.fpShort || env.fp !== owner.fpShort) return null;
      const ok = await C.verify(owner.sgPub, env.s,
        C.concat(C.utf8(`g|${id.fpShort}|${env.ep}`), C.b64d(env.i), C.b64d(env.c)));
      if (!ok) return null;
      const ePub = await C.importDhPub(env.e);
      const [lo, hi] = [env.fp, id.fpShort].sort();
      const sec = await C.hkdfAesKey(await C.ecdh(id.dhPriv, ePub),
        C.utf8(`erus-grant-v1|${lo}|${hi}`), 'ck');
      const o = JSON.parse(C.fromUtf8(await C.aesDec(sec, env.i, env.c, C.utf8('g'))));
      if (typeof o.ck !== 'string' || o.ep !== env.ep) return null;
      return { ck: C.b64d(o.ck), epoch: o.ep };
    } catch { return null; }
  }

  // owner -> member: epoch advances, CK is re-granted to everyone EXCEPT `to`.
  // The kick notice itself goes over the lobby so the kicked client knows.
  async function makeKick(id, toFp, epoch) {
    const s = await C.sign(id.signPriv, C.utf8(`x|${toFp}|${epoch}`));
    return { k: 'x', to: toFp, fp: id.fpShort, ep: epoch, s };
  }
  async function verifyKick(env, owner) {
    try {
      return env.k === 'x' && env.fp === owner.fpShort &&
        await C.verify(owner.sgPub, env.s, C.utf8(`x|${env.to}|${env.ep}`));
    } catch { return false; }
  }

  // owner broadcast: authoritative member/pending lists + current epoch.
  async function makeMeta(id, members, pending, epoch) {
    const body = { ms: members, ps: pending, ep: epoch };
    const s = await C.sign(id.signPriv, C.utf8('m|' + JSON.stringify(body)));
    return { k: 'm', fp: id.fpShort, ...body, s };
  }
  async function verifyMeta(env, owner) {
    try {
      if (env.k !== 'm' || env.fp !== owner.fpShort) return null;
      const body = { ms: env.ms, ps: env.ps, ep: env.ep };
      if (!await C.verify(owner.sgPub, env.s, C.utf8('m|' + JSON.stringify(body)))) return null;
      if (!Array.isArray(env.ms) || env.ms.length > 500 || !Array.isArray(env.ps)) return null;
      return body;
    } catch { return null; }
  }

  // Signal-style safety number for out-of-band verification
  async function safetyNumber(fpA, dhJwkA, fpB, dhJwkB) {
    const a = `ERUS-SN/1|${fpA}|${C.canonPub(dhJwkA)}`;
    const b = `ERUS-SN/1|${fpB}|${C.canonPub(dhJwkB)}`;
    const h = await C.sha256(C.utf8([a, b].sort().join('\n')));
    return C.b32e(h).slice(0, 32).replace(/(.{4})/g, '$1 ').trim();
  }

  const P = { makeAnnounce, verifyAnnounce, roomFromSecret, newInvite,
    roomSeal, roomOpen, dmNew, dmSend, dmRecv, safetyNumber,
    contentFromCk, makeGrant, openGrant, makeKick, verifyKick, makeMeta, verifyMeta };
  if (typeof module !== 'undefined' && module.exports) module.exports = P;
  else root.ERUSP = P;
})(typeof self !== 'undefined' ? self : globalThis);
