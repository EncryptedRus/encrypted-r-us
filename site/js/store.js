/* ENCRYPTED R US — encrypted local history.
 * Every record is AES-GCM sealed under a storage key derived from your
 * identity's private key material. Anyone copying the IndexedDB files —
 * forensic image, other OS user, malware that only lifts the profile dir —
 * gets ciphertext. Only the loaded identity can open them.
 */
(function (root) {
  'use strict';
  const C = root.ERUS;
  const DB = 'erus-history', STORE = 'log', ROOMS = 'rooms';
  let key = null;

  async function init(identity) {
    // Storage key = HKDF over the private DH scalar: only this identity opens it.
    const priv = await C.exportJwk(identity.dhPriv);
    const mix = await C.sha256(C.utf8(priv.d + '|erus-store'));
    key = await C.hkdfAesKey(mix, C.utf8('erus-history-v1'), 'rec');
  }

  function db() {
    return new Promise((res, rej) => {
      const r = indexedDB.open(DB, 2);
      r.onupgradeneeded = () => {
        if (!r.result.objectStoreNames.contains(STORE)) {
          const s = r.result.createObjectStore(STORE, { keyPath: 'h' });
          s.createIndex('room', 'room', { unique: false });
        }
        if (!r.result.objectStoreNames.contains(ROOMS))
          r.result.createObjectStore(ROOMS, { keyPath: 'h' });
      };
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
  }

  async function put(roomTag, msg) {
    if (!key) return;
    const body = C.utf8(JSON.stringify(msg));
    const { iv, ct } = await C.aesEnc(key, body, C.utf8(roomTag));
    const h = C.b64e(await C.sha256(C.concat(C.utf8(roomTag), C.utf8(msg.mid))));
    const d = await db();
    await new Promise((res, rej) => {
      const t = d.transaction(STORE, 'readwrite').objectStore(STORE)
        .put({ h, room: roomTag, ts: msg.ts || Date.now(), i: iv, c: ct });
      t.onsuccess = () => res(); t.onerror = () => rej(t.error);
    });
  }

  async function all(roomTag) {
    if (!key) return [];
    const d = await db();
    const rows = await new Promise((res, rej) => {
      const t = d.transaction(STORE).objectStore(STORE).index('room')
        .getAll(IDBKeyRange.only(roomTag));
      t.onsuccess = () => res(t.result || []); t.onerror = () => rej(t.error);
    });
    const out = [];
    for (const r of rows.sort((a, b) => a.ts - b.ts)) {
      try {
        const pt = await C.aesDec(key, r.i, r.c, C.utf8(roomTag));
        out.push(JSON.parse(C.fromUtf8(pt)));
      } catch { /* tampered or wrong identity — skip */ }
    }
    return out;
  }

  async function clear(roomTag) {
    const d = await db();
    const rows = await new Promise((res, rej) => {
      const t = d.transaction(STORE).objectStore(STORE).index('room')
        .getAllKeys(IDBKeyRange.only(roomTag));
      t.onsuccess = () => res(t.result || []); t.onerror = () => rej(t.error);
    });
    const st = (await db()).transaction(STORE, 'readwrite').objectStore(STORE);
    await Promise.all(rows.map(k => new Promise(res => {
      const r = st.delete(k); r.onsuccess = r.onerror = () => res();
    })));
  }

  // Joined-room persistence: the room secret IS the room key, so it gets the
  // same AES-GCM treatment as messages — sealed under the identity key.
  async function putRoom(tag, rec) {
    if (!key) return;
    const { iv, ct } = await C.aesEnc(key, C.utf8(JSON.stringify(rec)), C.utf8('erus-room'));
    const h = C.b64e(await C.sha256(C.utf8('room:' + tag)));
    const d = await db();
    await new Promise((res, rej) => {
      const t = d.transaction(ROOMS, 'readwrite').objectStore(ROOMS)
        .put({ h, i: iv, c: ct });
      t.onsuccess = () => res(); t.onerror = () => rej(t.error);
    });
  }

  async function allRooms() {
    if (!key) return [];
    const d = await db();
    const rows = await new Promise((res, rej) => {
      const t = d.transaction(ROOMS).objectStore(ROOMS).getAll();
      t.onsuccess = () => res(t.result || []); t.onerror = () => rej(t.error);
    });
    const out = [];
    for (const r of rows) {
      try {
        out.push(JSON.parse(C.fromUtf8(await C.aesDec(key, r.i, r.c, C.utf8('erus-room')))));
      } catch { /* tampered or wrong identity — skip */ }
    }
    return out;
  }

  async function delRoom(tag) {
    const d = await db();
    const h = C.b64e(await C.sha256(C.utf8('room:' + tag)));
    await new Promise(res => {
      const r = d.transaction(ROOMS, 'readwrite').objectStore(ROOMS).delete(h);
      r.onsuccess = r.onerror = () => res();
    });
  }

  root.ERUSST = { init, put, all, clear, putRoom, allRooms, delRoom };
})(typeof self !== 'undefined' ? self : globalThis);
