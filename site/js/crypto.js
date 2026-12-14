/* ENCRYPTED R US — crypto core.
 * Isomorphic: runs in Tor Browser (WebCrypto) and Node >=19 (global crypto).
 * No third-party code. Everything here is dependency-free on purpose.
 */
(function (root) {
  'use strict';

  const subtle = crypto.subtle;
  const te = new TextEncoder();
  const td = new TextDecoder();

  // ---------- encoding ----------

  function b64e(buf) {
    const b = buf instanceof ArrayBuffer ? new Uint8Array(buf) : buf;
    let s = '';
    for (let i = 0; i < b.length; i += 0x8000)
      s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64d(str) {
    const s = str.replace(/-/g, '+').replace(/_/g, '/');
    const pad = s.length % 4 ? '='.repeat(4 - (s.length % 4)) : '';
    const bin = atob(s + pad);
    const b = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
    return b;
  }

  const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  function b32e(buf) {
    const b = buf instanceof ArrayBuffer ? new Uint8Array(buf) : buf;
    let out = '', bits = 0, val = 0;
    for (let i = 0; i < b.length; i++) {
      val = (val << 8) | b[i]; bits += 8;
      while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32[(val << (5 - bits)) & 31];
    return out;
  }

  function concat(...arrs) {
    let n = 0;
    const u8 = arrs.map(a => a instanceof ArrayBuffer ? new Uint8Array(a) : a);
    u8.forEach(a => n += a.length);
    const out = new Uint8Array(n);
    let o = 0;
    u8.forEach(a => { out.set(a, o); o += a.length; });
    return out;
  }

  const utf8 = s => te.encode(s);
  const fromUtf8 = b => td.decode(b);

  function rand(n) {
    const b = new Uint8Array(n);
    crypto.getRandomValues(b);
    return b;
  }

  // ---------- hashing ----------

  const sha256 = data => subtle.digest('SHA-256', data).then(b => new Uint8Array(b));

  // ---------- key generation ----------

  function genDH() {
    return subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  }
  function genSign() {
    return subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  }

  const exportJwk = k => subtle.exportKey('jwk', k);
  const importDhPub = jwk =>
    subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
  const importDhPriv = jwk =>
    subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const importSignPub = jwk =>
    subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
  const importSignPriv = jwk =>
    subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);

  // Canonical string for an EC public jwk — stable regardless of key order.
  const canonPub = jwk => `P-256|${jwk.x}|${jwk.y}`;

  // Fingerprint of a DH public jwk -> base32, e.g. "VXK49Q2PM7..."
  async function fingerprint(pubJwk) {
    const h = await sha256(utf8('ERUS-ID/1|' + canonPub(pubJwk)));
    return b32e(h);
  }

  // ---------- ECDH / HKDF ----------

  async function ecdh(priv, pub) {
    const bits = await subtle.deriveBits(
      { name: 'ECDH', public: pub }, priv, 256);
    return new Uint8Array(bits);
  }

  // RFC5869 HKDF-SHA256 -> raw bytes
  async function hkdf(ikm, salt, info, len) {
    const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: salt || new Uint8Array(32), info: utf8(info) },
      key, len * 8);
    return new Uint8Array(bits);
  }

  // HKDF -> AES-GCM-256 CryptoKey
  async function hkdfAesKey(ikm, salt, info) {
    const raw = await hkdf(ikm, salt, info, 32);
    return subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }

  // ---------- AEAD ----------

  async function aesEnc(key, plaintextBytes, aad) {
    const iv = rand(12);
    const ct = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad || new Uint8Array(0) }, key, plaintextBytes);
    return { iv: b64e(iv), ct: b64e(ct) };
  }

  async function aesDec(key, ivB64, ctB64, aad) {
    const pt = await subtle.decrypt(
      { name: 'AES-GCM', iv: b64d(ivB64), additionalData: aad || new Uint8Array(0) },
      key, b64d(ctB64));
    return new Uint8Array(pt);
  }

  // ---------- signatures ----------

  const sign = (priv, data) =>
    subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, data)
      .then(b => b64e(b));
  const verify = (pub, sigB64, data) =>
    subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, pub, b64d(sigB64), data);

  const ERUS = {
    b64e, b64d, b32e, concat, utf8, fromUtf8, rand,
    sha256, genDH, genSign,
    exportJwk, importDhPub, importDhPriv, importSignPub, importSignPriv,
    canonPub, fingerprint, ecdh, hkdf, hkdfAesKey, aesEnc, aesDec, sign, verify,
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = ERUS;
  else root.ERUS = ERUS;
})(typeof self !== 'undefined' ? self : globalThis);
