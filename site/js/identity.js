/* ENCRYPTED R US — device identity.
 * Your account IS this device: an ECDH + ECDSA keypair generated locally on
 * first launch and kept in IndexedDB. No password, no email, nothing to steal
 * or phish. Lose the device without a recovery file = lose the identity,
 * which is the correct threat model for an anonymous account.
 */
(function (root) {
  'use strict';
  const C = root.ERUS;

  const DB = 'erus-identity', STORE = 'keys';
  let mem = null;                                  // live identity, RAM only

  function db() {
    return new Promise((res, rej) => {
      const r = indexedDB.open(DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore(STORE);
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
  }

  async function idbGet(k) {
    const d = await db();
    return new Promise((res, rej) => {
      const t = d.transaction(STORE).objectStore(STORE).get(k);
      t.onsuccess = () => res(t.result || null);
      t.onerror = () => rej(t.error);
    });
  }
  async function idbPut(k, v) {
    const d = await db();
    return new Promise((res, rej) => {
      const t = d.transaction(STORE, 'readwrite').objectStore(STORE).put(v, k);
      t.onsuccess = () => res();
      t.onerror = () => rej(t.error);
    });
  }

  async function materialize(rec) {
    const dhPriv = await C.importDhPriv(rec.dh.priv);
    const dhPub = await C.importDhPub(rec.dh.pub);
    const signPriv = await C.importSignPriv(rec.sign.priv);
    const signPub = await C.importSignPub(rec.sign.pub);
    const fpFull = await C.fingerprint(rec.dh.pub);
    mem = {
      name: rec.name, created: rec.created,
      dhPriv, dhPub, signPriv, signPub,
      dhPubJwk: rec.dh.pub, signPubJwk: rec.sign.pub,
      fpFull, fpShort: fpFull.slice(0, 8),
    };
    return mem;
  }

  async function load() {
    if (mem) return mem;
    const rec = await idbGet('self');
    return rec ? materialize(rec) : null;
  }

  async function create(name) {
    const dh = await C.genDH(), sg = await C.genSign();
    const rec = {
      v: 1, name: name.slice(0, 48), created: Date.now(),
      dh: { pub: await C.exportJwk(dh.publicKey), priv: await C.exportJwk(dh.privateKey) },
      sign: { pub: await C.exportJwk(sg.publicKey), priv: await C.exportJwk(sg.privateKey) },
    };
    await idbPut('self', rec);
    return materialize(rec);
  }

  async function setName(name) {
    const rec = await idbGet('self');
    rec.name = name.slice(0, 48);
    await idbPut('self', rec);
    return materialize(rec);
  }

  // Recovery: the whole identity as a portable file. Guard it like a seed phrase.
  async function exportFile() {
    const rec = await idbGet('self');
    return 'ERUSKEY1.' + C.b64e(C.utf8(JSON.stringify(rec)));
  }
  async function importFile(text) {
    const raw = text.trim();
    if (!raw.startsWith('ERUSKEY1.')) throw new Error('not an ERUS key file');
    const rec = JSON.parse(C.fromUtf8(C.b64d(raw.slice(9))));
    if (rec.v !== 1 || !rec.dh || !rec.sign) throw new Error('bad key file');
    await idbPut('self', rec);
    return materialize(rec);
  }

  // Panic: drop every database this origin holds. Nothing survives.
  async function wipeAll() {
    mem = null;
    const names = await (indexedDB.databases ? indexedDB.databases() : Promise.resolve([]));
    const kills = (names.length ? names.map(d => d.name) : [DB, 'erus-history'])
      .filter(Boolean).map(n => new Promise(res => {
        const r = indexedDB.deleteDatabase(n);
        r.onsuccess = r.onerror = r.onblocked = () => res();
      }));
    try { sessionStorage.clear(); localStorage.clear(); } catch {}
    await Promise.all(kills);
  }

  root.ERUSID = { load, create, setName, exportFile, importFile, wipeAll,
    get current() { return mem; } };
})(typeof self !== 'undefined' ? self : globalThis);
