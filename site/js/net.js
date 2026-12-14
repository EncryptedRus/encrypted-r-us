/* ENCRYPTED R US — relay client.
 * Speaks to dumb relays over WebSocket. The relay sees opaque envelopes and
 * opaque room tags — never keys, names, or plaintext. Client supports an
 * ordered relay list with failover + backoff: lose one relay, keep talking.
 */
(function (root) {
  'use strict';

  class Net {
    constructor(relays) {
      this.relays = relays.slice();        // e.g. ['wss://a.onion/ws','ws://127.0.0.1:8787/ws']
      this.idx = 0; this.ws = null; this.up = false;
      this.rooms = new Set();              // subscribed tags
      this.onenv = () => {};               // (roomTag, env, fromSelf?)
      this.onroster = () => {};            // (roomTag, [announces])
      this.onstate = () => {};             // (stateStr, relayUrl)
      this.backoff = 750;
      this._connect();
    }

    get relay() { return this.relays[this.idx % this.relays.length]; }

    _connect() {
      const url = this.relay;
      this.onstate('connecting', url);
      let ws;
      try { ws = new WebSocket(url); } catch { return this._fail(); }
      this.ws = ws;
      ws.onopen = () => {
        this.up = true; this.backoff = 750;
        this.onstate('online', url);
        if (this.rooms.size)
          ws.send(JSON.stringify({ op: 'sub', rooms: [...this.rooms] }));
      };
      ws.onmessage = ev => {
        let m; try { m = JSON.parse(ev.data); } catch { return; }
        if (m.op === 'env') this.onenv(m.room, m.env);
        else if (m.op === 'roster') this.onroster(m.room, m.members || []);
        else if (m.op === 'kick') this._fail();
      };
      ws.onclose = () => this._fail();
      ws.onerror = () => { try { ws.close(); } catch {} };
    }

    _fail() {
      if (!this.up && this.ws && this.ws.readyState === WebSocket.OPEN) return;
      this.up = false;
      this.onstate('offline', this.relay);
      this.idx++;                          // next relay on the list
      setTimeout(() => this._connect(), this.backoff);
      this.backoff = Math.min(this.backoff * 1.7, 15000);
    }

    join(tag) {
      if (this.rooms.has(tag)) return;
      this.rooms.add(tag);
      if (this.up) this.ws.send(JSON.stringify({ op: 'sub', rooms: [tag] }));
    }

    leave(tag) {
      this.rooms.delete(tag);
      if (this.up) this.ws.send(JSON.stringify({ op: 'unsub', rooms: [tag] }));
    }

    send(tag, env) {
      if (!this.up) return false;
      this.ws.send(JSON.stringify({ op: 'pub', room: tag, env }));
      return true;
    }
  }

  root.ERUSNET = { Net };
})(typeof self !== 'undefined' ? self : globalThis);
