/* ENCRYPTED R US — application.
 * Glue between crypto / identity / store / net and the DOM.
 * Rules the whole file obeys:
 *   - user text only ever enters the DOM via textContent (no innerHTML, ever)
 *   - the relay is hostile: verify every signature, every announce
 *   - nothing plaintext touches disk except through ERUSST (AES-GCM)
 */
'use strict';
const C = ERUS, P = ERUSP, ID = ERUSID, ST = ERUSST;
const $ = s => document.querySelector(s);
const el = (tag, cls, txt) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (txt !== undefined) n.textContent = txt;
  return n;
};

/* ---------- state ---------- */
let me = null;                 // identity
let net = null;                // relay client
let views = new Map();         // viewId -> view
let active = null;             // current viewId
let dmSess = new Map();        // fp -> ratchet state
let peerBook = new Map();      // fp -> verified peer {name,dhJwk,sgJwk,dhPub,sgPub,fpFull}
let historyOn = localStorage.erusHist !== '0';
let escTimes = [];

const inboxTag = async dhJwk =>
  C.b64e(await C.hkdf(C.utf8(C.canonPub(dhJwk)), C.utf8('erus-inbox-v1'), 'tag', 16));

// door token arrives as /x/<tok>/ on the self-hosted relay & netlify edge,
// or as ?d=<tok> on pure-static hosts (github pages) that can't rewrite paths
const doorToken = () =>
  (location.pathname.match(/^\/x\/([\w-]{16})\//) || [])[1] ||
  new URLSearchParams(location.search).get('d') || '';

const relays = () => {
  const extra = (localStorage.erusRelays || '').split('\n').map(s => s.trim()).filter(Boolean);
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const k = doorToken();
  // ?r=<wss://relay> rides in on signed door links (netlify front + relay on a
  // tunnel) — the edge door HMAC-verifies it before serving anything
  const r = new URLSearchParams(location.search).get('r');
  const def = r && /^wss?:\/\/[\w.-]+/.test(r)
    ? `${r}/ws${k ? `?k=${k}` : ''}`
    : location.hostname ? `${proto}//${location.host}/ws${k ? `?k=${k}` : ''}` : null;
  return [def, ...extra].filter(Boolean);
};

/* ---------- views ---------- */
function view(id) { return views.get(id); }
function mkView(o) {
  const v = Object.assign({ msgs: [], seen: new Set(), waitingEnvs: [], burn: 0 }, o);
  views.set(o.id, v);
  return v;
}

async function openRoom(secretB64, label, opts = {}) {
  const room = await P.roomFromSecret(C.b64d(secretB64), label);
  const id = 'r:' + room.tag;
  if (views.has(id)) return views.get(id);
  const v = mkView({ id, type: 'room', tag: room.tag, room, label: label || room.tag.slice(0, 6),
    peers: new Map(),                                       // everyone announced (lobby)
    secure: !!opts.ownerFp, ownerFp: opts.ownerFp || null,
    members: new Map(), pending: new Map(),                 // admitted / waiting
    keys: {}, epoch: 0, contentTag: null,
    sealed: !!(opts.ownerFp && opts.ownerFp !== me.fpShort) && !opts.keys,
    removed: false, waitingEnvs: [] });
  v.isOwner = v.secure && v.ownerFp === me.fpShort;
  v.role = v.isOwner ? 'owner' : 'member';
  v.secret = secretB64;

  if (v.isOwner && !opts.keys) {                            // brand-new room
    v.epoch = 1; v.keys[1] = { raw: C.rand(32) };
  }
  if (opts.keys)                                            // reopening: restore epochs
    for (const ep in opts.keys) v.keys[+ep] = { raw: C.b64d(opts.keys[ep]) };
  if (opts.epoch) v.epoch = Math.max(v.epoch, +opts.epoch);
  if (v.keys[v.epoch]) {                                    // owner or admitted member
    const c = await P.contentFromCk(v.keys[v.epoch].raw);
    v.keys[v.epoch] = { ...v.keys[v.epoch], ...c };
    v.contentTag = c.tag; net.join(c.tag); v.sealed = false;
    if (v.isOwner) v.members.set(me.fpShort, { fpShort: me.fpShort, name: me.name });
  }
  persistRoom(v);
  net.join(room.tag);                                       // lobby — always
  const ann = await P.makeAnnounce(me, me.name);
  setTimeout(() => net.send(room.tag, ann), 400);
  v._reann = setInterval(async () => {
    net.send(room.tag, await P.makeAnnounce(me, me.name));
    if (v.isOwner) sendMeta(v);
  }, 90e3);
  if (historyOn) for (const m of await ST.all(room.tag)) pushMsg(v, m, true);
  renderSidebar(); return v;
}

function persistRoom(v) {
  const keys = {};
  for (const ep in v.keys) if (v.keys[ep].raw) keys[ep] = C.b64e(v.keys[ep].raw);
  ST.putRoom(v.tag, { secret: v.secret, label: v.label, ownerFp: v.ownerFp,
    epoch: v.epoch, keys });
}

async function setContent(v, ep, ck) {
  const c = await P.contentFromCk(ck);
  v.keys[ep] = { raw: ck, ...c };
  if (v.contentTag !== c.tag) {
    if (v.contentTag) net.leave(v.contentTag);
    v.contentTag = c.tag; net.join(c.tag);
  }
  v.epoch = Math.max(v.epoch, ep);
  v.sealed = false; v.removed = false;
  persistRoom(v);
  for (const env of v.waitingEnvs.splice(0)) await tryOpen(v, env);
  if (active === v.id) activate(v.id);
}

/* ---------- owner actions ---------- */
async function sendMeta(v) {
  net.send(v.tag, await P.makeMeta(me,
    [...v.members.keys()], [...v.pending.keys()], v.epoch));
}

async function admitPeer(v, fp) {
  const p = v.pending.get(fp) || v.peers.get(fp);
  if (!p || !v.keys[v.epoch]) return;
  net.send(v.tag, await P.makeGrant(me, fp, p.dhPub, v.keys[v.epoch].raw, v.epoch));
  v.pending.delete(fp); v.members.set(fp, p);
  await sendMeta(v); renderRoster(v);
}

async function kickPeer(v, fp) {
  const wasMember = v.members.has(fp);
  v.members.delete(fp); v.pending.delete(fp);
  v.epoch++;
  const ck = C.rand(32);
  const c = await P.contentFromCk(ck);
  v.keys[v.epoch] = { raw: ck, ...c };
  if (v.contentTag) net.leave(v.contentTag);
  v.contentTag = c.tag; net.join(c.tag);
  net.send(v.tag, await P.makeKick(me, fp, v.epoch));
  for (const [mfp, p] of v.members)                        // re-key the survivors
    if (mfp !== me.fpShort && p.dhPub)
      net.send(v.tag, await P.makeGrant(me, mfp, p.dhPub, ck, v.epoch));
  await sendMeta(v); persistRoom(v); renderRoster(v);
  sysMsg(v, wasMember ? `${fp} removed — new epoch ${v.epoch}` : `${fp} denied entry`);
}

async function removedFromRoom(v) {
  v.removed = true; v.sealed = true;
  v.keys = {}; if (v.contentTag) { net.leave(v.contentTag); v.contentTag = null; }
  persistRoom(v);
  sysMsg(v, 'the owner removed you. channel sealed.');
  if (active === v.id) activate(v.id);
}

async function openDm(fp) {
  const id = 'd:' + fp;
  if (views.has(id)) return views.get(id);
  const peer = peerBook.get(fp);
  const v = mkView({ id, type: 'dm', fp, peer });
  dmSess.set(fp, dmSess.get(fp) || P.dmNew());
  net.join(await inboxTag(peer.dhJwk));
  if (historyOn) for (const m of await ST.all('dm:' + fp)) pushMsg(v, m, true);
  renderSidebar(); return v;
}

/* ---------- envelope handling ---------- */
function roomByAnyTag(tag) {
  for (const v of views.values())
    if (v.type === 'room' && (v.tag === tag || v.contentTag === tag)) return v;
  return null;
}

async function onEnv(tag, env) {
  const v = roomByAnyTag(tag);
  const onLobby = v && tag === v.tag;
  const onContent = v && tag === v.contentTag;

  if (v && onLobby && env.k === 'a') {
    const p = await P.verifyAnnounce(env);
    if (p && p.fpShort !== me.fpShort) {
      const known = v.peers.get(p.fpShort);
      if (known && known.name !== p.name)
        sysMsg(v, `${known.name}#${p.fpShort} is now ${p.name}#${p.fpShort}`);
      else if (!known)
        sysMsg(v, `${p.name}#${p.fpShort} materialized`);
      v.peers.set(p.fpShort, p);
      peerBook.set(p.fpShort, p);
      if (v.secure) {
        if (v.isOwner) {
          if (v.members.has(p.fpShort) && v.keys[v.epoch]) {
            // returning member — re-arm them with the current epoch key
            net.send(v.tag, await P.makeGrant(me, p.fpShort, p.dhPub,
              v.keys[v.epoch].raw, v.epoch));
          } else if (!v.pending.has(p.fpShort)) {
            v.pending.set(p.fpShort, p);
            sysMsg(v, `${p.name}#${p.fpShort} is knocking`);
          }
          await sendMeta(v);
        } else if (!v.members.has(p.fpShort)) v.pending.set(p.fpShort, p);
      }
      for (const env2 of v.waitingEnvs.splice(0)) await tryOpen(v, env2);
      if (active === v.id) renderRoster(v);
    }
    return;
  }

  if (v && onLobby && v.secure && !v.isOwner) {
    const owner = v.peers.get(v.ownerFp);
    if (env.k === 'g' && env.to === me.fpShort && owner) {
      const g = await P.openGrant(me, env, owner);
      if (g) { await setContent(v, g.epoch, g.ck); sysMsg(v, 'admitted — channel open'); }
      return;
    }
    if (env.k === 'x' && env.to === me.fpShort && owner) {
      if (await P.verifyKick(env, owner)) return removedFromRoom(v);
      return;
    }
    if (env.k === 'm' && owner) {
      const body = await P.verifyMeta(env, owner);
      if (body) {
        if (!body.ms.includes(me.fpShort) && !v.sealed) return removedFromRoom(v);
        v.members = new Map();
        for (const fp of body.ms) v.members.set(fp, v.peers.get(fp) || { fpShort: fp });
        v.pending = new Map();
        for (const fp of body.ps)
          if (fp !== me.fpShort && !body.ms.includes(fp))
            v.pending.set(fp, v.peers.get(fp) || { fpShort: fp });
        if (active === v.id) renderRoster(v);
      }
      return;
    }
  }

  if (v && env.k === 'r' && (onContent || (!v.secure && onLobby))) return tryOpen(v, env);

  // direct message into my inbox?
  if (env.k === 'd' && env.to === me.fpShort) {
    const peer = peerBook.get(env.fp);
    if (!peer) return;                                     // no verified announce yet
    const st = dmSess.get(env.fp) || P.dmNew(); dmSess.set(env.fp, st);
    const m = await P.dmRecv(st, me, env, peer);
    if (!m) return;
    const dv = view('d:' + env.fp) || await openDm(env.fp);
    pushMsg(dv, { mid: m.mid, fp: env.fp, name: peer.name, text: m.text, ts: Date.now(), img: m.img });
    if (active !== dv.id) dv.unread = (dv.unread || 0) + 1;
    renderSidebar();
  }
}

async function tryOpen(v, env) {
  let room = v.room;
  if (v.secure) {
    const k = v.keys[env.ep || v.epoch];
    if (!k) { v.waitingEnvs.push(env); return; }           // mid-rotation — grant lands soon
    room = { key: k.key, tag: v.contentTag };
  }
  const m = await P.roomOpen(room, env, v.peers);
  if (!m) return;
  if (m.unknown) { v.waitingEnvs.push(env); return; }      // announce hasn't landed yet
  if (m.fp === me.fpShort) return;                         // backlog echo of our own
  pushMsg(v, { mid: m.mid, fp: m.fp, name: m.name, text: m.text, ts: Date.now(), img: m.img });
  if (active !== v.id) v.unread = (v.unread || 0) + 1;
  renderSidebar();
}

function onRoster(tag, members) {
  const v = view('r:' + tag);
  if (!v) return;
  for (const env of members) onEnv(tag, env);
}

/* ---------- sending ---------- */
async function sendMessage(text, img) {
  const v = view(active); if (!v) return;
  if (v.type === 'room') {
    if (v.sealed || v.removed) return;
    const roomObj = v.secure ? { key: v.keys[v.epoch].key, tag: v.contentTag } : v.room;
    const env = await P.roomSeal(roomObj, me, me.name, text, v.secure ? v.epoch : undefined, img);
    net.send(v.secure ? v.contentTag : v.tag, env);
    const mine = await P.roomOpen(roomObj, env, new Map([[me.fpShort, {
      sgPub: me.signPub, fpShort: me.fpShort }]]));
    if (mine) pushMsg(v, { mid: mine.mid, fp: me.fpShort, name: me.name, text,
      ts: Date.now(), me: true, img: mine.img });
  } else {
    const st = dmSess.get(v.fp);
    const env = await P.dmSend(st, me, v.fp, st.their || v.peer.dhPub, text, img);
    const { _mid, ...wire } = env;                       // _mid is local-only
    const tag = await inboxTag(v.peer.dhJwk);
    net.join(tag); net.send(tag, wire);
    pushMsg(v, { mid: _mid, fp: me.fpShort, name: me.name, text, ts: Date.now(), me: true, img });
  }
}

async function sendCurrent() {
  const inp = $('#composer-in'), text = inp.value.trim();
  if (!text || !active) return;
  await sendMessage(text, null);
  inp.value = ''; inp.focus();
}

/* ---------- images: paste / attach -> compress+sanitize -> seal ---------- */
async function prepImage(file) {
  let bmp;
  try { bmp = await createImageBitmap(file); } catch { return null; }
  const MAX = 1600;
  const s = Math.min(1, MAX / Math.max(bmp.width, bmp.height));
  let w = Math.max(1, Math.round(bmp.width * s)), h = Math.max(1, Math.round(bmp.height * s));
  const draw = (w2, h2) => {
    const cv = document.createElement('canvas'); cv.width = w2; cv.height = h2;
    cv.getContext('2d').drawImage(bmp, 0, 0, w2, h2); return cv;
  };
  // canvas re-encode: strips metadata AND any embedded script payloads
  let blob = await new Promise(r => draw(w, h).toBlob(r, 'image/webp', .85))
          || await new Promise(r => draw(w, h).toBlob(r, 'image/jpeg', .85));
  if (!blob) return null;
  if (blob.size > 460000) {                              // shrink till it fits the wire
    const s2 = Math.sqrt(460000 / blob.size) * .92;
    w = Math.max(1, Math.round(w * s2)); h = Math.max(1, Math.round(h * s2));
    blob = await new Promise(r => draw(w, h).toBlob(r, 'image/jpeg', .8));
    if (!blob || blob.size > 480000) return null;
  }
  const bytes = new Uint8Array(await blob.arrayBuffer());
  return { d: C.b64e(bytes), t: blob.type, w, h };
}

async function sendImageFile(file) {
  const v = view(active); if (!v || !file) return;
  if (v.sealed || v.removed) return;
  const inp = $('#composer-in'), caption = inp.value.trim();
  inp.value = '';
  sysMsg(v, 'sealing image…');
  const img = await prepImage(file);
  if (!img) return sysMsg(v, 'could not seal that image (too large or weird)');
  await sendMessage(caption, img);
}

/* ---------- rendering ---------- */
function fpColor(fp) {                                       // deterministic hue from fp
  let h = 0; for (const c of fp) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return `hsl(${h % 360} 70% 62%)`;
}

function pushMsg(v, m, silent) {
  if (!/^[\w-]{1,64}$/.test(m.mid || '')) m.mid = 'x' + C.b64e(C.rand(12));
  if (v.seen.has(m.mid)) return;
  v.seen.add(m.mid);
  if (v.seen.size > 4000) v.seen.clear();
  v.msgs.push(m);
  if (historyOn && !silent) ST.put(v.type === 'dm' ? 'dm:' + v.fp : v.tag, m);
  if (active === v.id) drawMsg(v, m);
  const burn = v.burn || +($('#burn').value || 0);
  if (burn && !m.sys) setTimeout(() => {
    const n = document.querySelector(`[data-mid="${m.mid}"]`);
    if (n) n.remove();
  }, burn * 1000);
}

function sysMsg(v, text) {
  v.msgs.push({ sys: true, text, ts: Date.now(), mid: 's' + Math.random() });
  if (active === v.id) drawSys(text);
}

function drawSys(text) {
  const n = el('div', 'msg sys', text);
  $('#msgs').append(n); scrollBottom();
}

const imgUrl = im => URL.createObjectURL(new Blob([C.b64d(im.d)], { type: im.t }));

function drawMsg(v, m) {
  if (m.sys) return drawSys(m.text);
  const row = el('div', 'msg' + (m.me ? ' me' : ''));
  row.dataset.mid = m.mid;
  const head = el('div', 'mh');
  const who = el('span', 'who', `${m.name}#${m.fp}`);
  who.style.color = fpColor(m.fp);
  head.append(who, el('span', 'ts', new Date(m.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })));
  const body = el('div', 'mb');
  if (m.img) {
    const im = el('img', 'msgimg');
    im.alt = '[sealed image]'; im.loading = 'lazy';
    im.src = imgUrl(m.img);
    im.onclick = () => {
      $('#imgview-img').src = im.src;
      $('#imgview').style.display = 'flex';
    };
    body.append(im);
  }
  if (m.text) body.append(el('span', 'cap', m.text));
  row.append(head, body);
  $('#msgs').append(row); scrollBottom();
}
const scrollBottom = () => { const b = $('#msgs'); b.scrollTop = b.scrollHeight; };

function renderSidebar() {
  const rl = $('#room-list'); rl.textContent = '';
  const dl = $('#dm-list'); dl.textContent = '';
  for (const v of views.values()) {
    const b = el('button', 'nav' + (v.id === active ? ' on' : ''));
    const label = v.type === 'room' ? `# ${v.label}` : `@ ${v.peer.name}#${v.fp}`;
    b.append(el('span', 'nl', label));
    if (v.unread) b.append(el('span', 'un', String(v.unread)));
    b.onclick = () => activate(v.id);
    (v.type === 'room' ? rl : dl).append(b);
  }
  if (active && view(active).type === 'room') renderRoster(view(active));
}

function renderRoster(v) {
  const r = $('#roster'); r.textContent = '';
  const who = (fp, name) => {
    const w = el('span', 'pw', `${name}#${fp}`);
    w.style.color = fpColor(fp); return w;
  };
  const selfRow = el('div', 'peer');
  selfRow.append(who(me.fpShort, me.name),
    el('span', 'you', v.isOwner ? 'you · owner' : 'you'));
  r.append(selfRow);

  const memberRows = v.secure ? [...v.members.entries()] : [...v.peers.entries()];
  for (const [fp, p] of memberRows) {
    if (fp === me.fpShort) continue;
    const row = el('div', 'peer');
    row.append(who(fp, p.name || 'anon'));
    if (fp === v.ownerFp) { row.append(el('span', 'you', 'owner')); }
    else {
      const btns = el('span', 'pbtns');
      const dm = el('button', 'ghost', 'dm');
      dm.onclick = () => openDm(fp).then(dv => activate(dv.id));
      btns.append(dm);
      if (v.isOwner) {
        const k = el('button', 'ghost danger', 'kick');
        k.onclick = () => kickPeer(v, fp);
        btns.append(k);
      }
      row.append(btns);
    }
    r.append(row);
  }

  if (v.secure && v.pending.size) {
    r.append(el('div', 'sec-h rst', 'knocking'));
    for (const [fp, p] of v.pending) {
      const row = el('div', 'peer knock');
      row.append(who(fp, p.name || 'anon'));
      if (v.isOwner) {
        const btns = el('span', 'pbtns');
        const a = el('button', 'ghost', 'admit');
        a.onclick = () => admitPeer(v, fp);
        const d = el('button', 'ghost danger', 'deny');
        d.onclick = () => kickPeer(v, fp);
        btns.append(a, d); row.append(btns);
      } else row.append(el('span', 'you', 'waiting'));
      r.append(row);
    }
  }
  $('#member-count').textContent = `${(v.secure ? v.members.size : v.peers.size + 1)} here` +
    (v.secure && v.pending.size ? ` · ${v.pending.size} knocking` : '');
}

function activate(id) {
  active = id;
  document.body.classList.remove('side-open', 'roster-open');
  const v = view(id);
  v.unread = 0;
  $('#msgs').textContent = '';
  $('#empty').style.display = 'none';
  $('#chat').style.display = 'flex';
  $('#chat-title').textContent = v.type === 'room' ? '#' + v.label : '@' + v.peer.name + '#' + v.fp;
  $('#chat-sub').textContent = v.type === 'room'
    ? (v.secure
        ? `epoch ${v.epoch} · owner-gated · aes-256-gcm  ·  ${v.isOwner ? 'you own this channel' : 'admit-only'}`
        : `tag ${v.tag.slice(0, 18)}…  ·  aes-256-gcm  ·  invite-only`)
    : 'ratcheted dm · forward secret · verify before you trust';
  $('#verify-btn').style.display = v.type === 'dm' ? '' : 'none';
  $('#member-count').style.display = v.type === 'room' ? '' : 'none';
  $('#roster-wrap').style.display = v.type === 'room' ? '' : 'none';
  const inp = $('#composer-in');
  if (v.removed)      { inp.disabled = true;  inp.placeholder = 'removed by owner.'; }
  else if (v.sealed)  { inp.disabled = true;  inp.placeholder = 'sealed — waiting for the owner to let you in.'; }
  else                { inp.disabled = false; inp.placeholder = 'type. enter sends. everything is sealed before it leaves.'; }
  if (v.sealed || v.removed)
    drawSys(v.removed ? '⛔ you were removed by the owner — channel sealed'
                      : '🔒 sealed — you are on the doorstep. the owner sees you knocking.');
  for (const m of v.msgs) m.sys ? drawSys(m.text) : drawMsg(v, m);
  renderSidebar();
}

/* ---------- modals ---------- */
function modal(html) {
  $('#modal').style.display = 'flex';
  const b = $('#modal-box'); b.textContent = '';
  b.append(...(Array.isArray(html) ? html : [html]));
}
const closeModal = () => $('#modal').style.display = 'none';

async function showVerify() {
  const v = view(active); if (!v || v.type !== 'dm') return;
  const sn = await P.safetyNumber(me.fpShort, me.dhPubJwk, v.peer.fpShort, v.peer.dhJwk);
  const h = el('h3', null, 'VERIFY THIS CHANNEL');
  const p = el('p', 'dim',
    `Compare this number with ${v.peer.name}#${v.peer.fpShort} over a channel you already trust. ` +
    `If it matches on their screen, no one — not the relay, not the network — is between you.`);
  const code = el('div', 'safety', sn);
  const x = el('button', 'btn', 'close'); x.onclick = closeModal;
  modal([h, p, code, x]);
}

function showSettings() {
  const h = el('h3', null, 'CONTROL PANEL');
  const l0 = el('div', 'fld-label', 'callsign (name only — your #id never changes)');
  const nm = el('input', 'in');
  nm.value = me.name; nm.maxLength = 24; nm.spellcheck = false;
  const l1 = el('div', 'fld-label', 'extra relays (one per line — onion addresses welcome)');
  const ta = el('textarea', 'in ta');
  ta.value = localStorage.erusRelays || ''; ta.rows = 3;
  ta.placeholder = 'ws://127.0.0.1:8787/ws';
  const l2 = el('label', 'fld-label ck');
  const ck = el('input'); ck.type = 'checkbox'; ck.checked = historyOn;
  l2.append(ck, document.createTextNode(' encrypted local history'));
  const row = el('div', 'row');
  const save = el('button', 'btn', 'save');
  save.onclick = async () => {
    const newName = nm.value.trim().replace(/[^\w\- ]/g, '').slice(0, 24);
    if (newName && newName !== me.name) {
      me = await ID.setName(newName);
      $('#me-chip').textContent = `${me.name}#${me.fpShort}`;
      const ann = await P.makeAnnounce(me, me.name);       // tell every room
      for (const v of views.values())
        if (v.type === 'room') net.send(v.tag, ann);
    }
    localStorage.erusRelays = ta.value;
    const was = historyOn; historyOn = ck.checked;
    localStorage.erusHist = ck.checked ? '1' : '0';
    if (was && !historyOn) for (const v of views.values()) ST.clear(v.type === 'dm' ? 'dm:' + v.fp : v.tag);
    closeModal(); location.reload();
  };
  const exp = el('button', 'btn ghost', 'export identity');
  exp.onclick = async () => {
    const blob = new Blob([await ID.exportFile()], { type: 'application/octet-stream' });
    const a = el('a'); a.href = URL.createObjectURL(blob);
    a.download = `erus-${me.fpShort}.key`; a.click();
  };
  row.append(save, exp);
  modal([h, l0, nm, l1, ta, l2, row]);
}

function showJoin() {
  const h = el('h3', null, 'JOIN A ROOM');
  const p = el('p', 'dim', 'Paste an invite code. It never touches the relay — the code IS the key.');
  const ta = el('textarea', 'in ta'); ta.rows = 2; ta.placeholder = 'erus1.<label>.<secret>';
  const row = el('div', 'row');
  const go = el('button', 'btn', 'enter');
  go.onclick = async () => {
    const t = ta.value.trim();
    const m = t.match(/^erus1\.([^.]*)\.([\w-]+)(?:\.([A-Z2-7]{8}))?$/);
    try {
      const v = await openRoom(m[2], decodeURIComponent(m[1] || 'unnamed'),
        { ownerFp: m[3] || null });
      closeModal(); activate(v.id);
    } catch { ta.value = ''; ta.placeholder = 'bad invite'; }
  };
  const mk = el('button', 'btn ghost', 'or create new');
  mk.onclick = async () => {
    const inv = P.newInvite();
    const label = prompt('room label (public hint only, e.g. "ops"):') || 'room';
    const v = await openRoom(inv.code, label, { ownerFp: me.fpShort });
    closeModal(); activate(v.id);
    const h2 = el('h3', null, 'INVITE — SHARE OUT OF BAND');
    const p2 = el('p', 'dim', 'Whoever holds this can knock. Only you can let them in.');
    const code = el('div', 'safety', `erus1.${encodeURIComponent(label)}.${inv.code}.${me.fpShort}`);
    const cp = el('button', 'btn', 'copy'); cp.onclick = () => {
      navigator.clipboard.writeText(code.textContent); cp.textContent = 'copied';
    };
    modal([h2, p2, code, cp]);
  };
  row.append(go, mk); modal([h, p, ta, row]);
}

/* ---------- panic ---------- */
async function panic() {
  await ID.wipeAll();
  location.replace('about:blank');
}
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    escTimes.push(Date.now());
    escTimes = escTimes.filter(t => Date.now() - t < 1500);
    if (escTimes.length >= 3) panic();
  }
});

/* ---------- onboarding ---------- */
async function onboard() {
  $('#boot').style.display = 'flex';
  $('#boot-form').style.display = 'block';
  $('#name-in').focus();

  $('#name-go').onclick = async () => {
    const name = $('#name-in').value.trim().replace(/[^\w\- ]/g, '').slice(0, 24);
    if (!name) return;
    me = await ID.create(name);
    $('#boot').style.display = 'none';
    const h = el('h3', null, 'IDENTITY FORGED');
    const p = el('p', 'dim',
      'This device is now your account — it logs you in automatically, forever. ' +
      'Your id is below. Names can be spoofed; the id cannot. Save a recovery key ' +
      'if you ever want this identity on another machine.');
    const code = el('div', 'safety', `${me.name}#${me.fpShort}\n${me.fpFull}`);
    const a = el('button', 'btn', 'download recovery key');
    a.onclick = async () => {
      const blob = new Blob([await ID.exportFile()], { type: 'application/octet-stream' });
      const x = el('a'); x.href = URL.createObjectURL(blob);
      x.download = `erus-${me.fpShort}.key`; x.click();
    };
    const go = el('button', 'btn', 'enter the wire');
    go.onclick = () => { closeModal(); enter(); };
    modal([h, p, code, a, go]);
  };
  $('#name-in').addEventListener('keydown', e => { if (e.key === 'Enter') $('#name-go').click(); });

  // returning device with an existing key file?
  $('#restore-in').onchange = async e => {
    const f = e.target.files[0]; if (!f) return;
    try {
      me = await ID.importFile(await f.text());
      $('#boot').style.display = 'none'; closeModal(); enter();
    } catch { alert('unreadable key file'); }
  };
}

/* ---------- boot ---------- */
async function enter() {
  await ST.init(me);
  net = new ERUSNET.Net(relays());
  net.onenv = onEnv; net.onroster = onRoster;
  net.onstate = (s, url) => {
    const d = $('#relay-dot');
    d.className = 'led ' + (s === 'online' ? 'g' : s === 'connecting' ? 'a' : 'r');
    $('#relay-txt').textContent = s === 'online' ? `relay ${new URL(url).host}` : s;
  };
  inboxTag(me.dhPubJwk).then(t => net.join(t));            // my DM inbox
  $('#me-chip').textContent = `${me.name}#${me.fpShort}`;
  $('#me-chip').style.color = fpColor(me.fpShort);
  $('#me-chip').onclick = showSettings;
  $('#me-chip').title = 'tap to edit';
  $('#shell').style.display = 'grid';
  for (const r of await ST.allRooms())
    await openRoom(r.secret, r.label, r);
  if (!views.size) $('#empty').style.display = 'flex';
}

(async function boot() {
  $('#composer-in').addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendCurrent(); } });
  $('#send-btn').onclick = sendCurrent;
  $('#join-btn').onclick = showJoin;
  $('#verify-btn').onclick = showVerify;
  $('#set-btn').onclick = showSettings;
  $('#menu-btn').onclick = () => document.body.classList.toggle('side-open');
  $('#scrim').onclick = () => document.body.classList.remove('side-open', 'roster-open');
  $('#member-count').onclick = () => document.body.classList.toggle('roster-open');
  $('#attach-btn').onclick = () => $('#file-in').click();
  $('#file-in').onchange = e => { sendImageFile(e.target.files[0]); e.target.value = ''; };
  $('#imgview').onclick = () => $('#imgview').style.display = 'none';
  document.addEventListener('paste', async e => {
    if (!active || getComputedStyle($('#chat')).display === 'none') return;
    const item = [...(e.clipboardData?.items || [])].find(i => i.type.startsWith('image/'));
    if (!item) return;
    e.preventDefault();
    sendImageFile(item.getAsFile());
  });
  $('#modal').onclick = e => { if (e.target.id === 'modal') closeModal(); };

  me = await ID.load();
  if (me) enter(); else onboard();
})();
