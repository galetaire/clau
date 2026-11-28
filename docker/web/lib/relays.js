'use strict';

// Connections to Nostr relays (NIP-01) with Node's built-in WebSocket: one
// subscription per relay, reconnecting with backoff, answering NIP-42 AUTH
// challenges, and publishing events to every open relay.
const {EventEmitter} = require('events');

const MAX_BACKOFF = 5 * 60 * 1000;
const QUEUE_TTL = 60 * 1000;

class Relay {
  constructor(pool, url) {
    this.pool = pool;
    this.url = url;
    this.status = 'connecting';
    this.error = '';
    this.attempts = 0;
    this.queue = []; // events waiting for the connection: {event, expires}
    this.sent = new Map(); // event id -> event, to resend after AUTH
    this.closed = false;
    this.connect();
  }

  connect() {
    if (this.closed) return;
    this.status = 'connecting';
    let ws;
    try {
      ws = new WebSocket(this.url);
    } catch (e) {
      return this.retry(e.message);
    }
    this.ws = ws;
    ws.onopen = () => {
      this.status = 'open';
      this.error = '';
      this.attempts = 0;
      this.subscribe();
      const now = Date.now();
      for (const {event, expires} of this.queue.splice(0)) if (expires > now) this.send(['EVENT', event], event);
    };
    ws.onmessage = message => this.receive(message.data);
    ws.onerror = event => {
      this.error = (event && event.message) || 'connection error';
    };
    ws.onclose = () => {
      if (this.ws !== ws) return;
      this.ws = null;
      this.retry(this.error || 'closed');
    };
  }

  retry(reason) {
    if (this.closed) return;
    this.status = 'closed';
    this.error = reason;
    const delay = Math.min(MAX_BACKOFF, 2000 * 2 ** Math.min(this.attempts++, 8));
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.connect(), delay);
  }

  subscribe() {
    const filter = this.pool.filter();
    if (filter && this.ws && this.status === 'open') this.ws.send(JSON.stringify(['REQ', 'clau', filter]));
  }

  send(message, event) {
    if (event) {
      this.sent.set(event.id, event);
      if (this.sent.size > 200) this.sent.delete(this.sent.keys().next().value);
    }
    try {
      this.ws.send(JSON.stringify(message));
    } catch (e) {
      // the close handler reconnects
    }
  }

  publish(event) {
    if (this.status === 'open' && this.ws) this.send(['EVENT', event], event);
    else this.queue.push({event, expires: Date.now() + QUEUE_TTL});
  }

  receive(data) {
    let message;
    try {
      message = JSON.parse(String(data));
    } catch (e) {
      return;
    }
    if (!Array.isArray(message)) return;
    const [type, ...rest] = message;
    if (type === 'EVENT' && rest[0] === 'clau' && rest[1]) this.pool.emit('event', rest[1], this.url);
    else if (type === 'AUTH' && typeof rest[0] === 'string') this.auth(rest[0]);
    else if (type === 'OK' && rest[1] === false && /^auth-required/.test(String(rest[2] || ''))) this.authPending = rest[0];
    else if (type === 'CLOSED' && /^auth-required/.test(String(rest[1] || ''))) this.resubscribe = true;
    else if (type === 'NOTICE') this.error = String(rest[0] || '').slice(0, 200);
  }

  // NIP-42: prove who we are, then retry what the relay refused before AUTH
  auth(challenge) {
    const event = this.pool.signAuth && this.pool.signAuth({
      kind: 22242, content: '', tags: [['relay', this.url], ['challenge', challenge]],
    });
    if (!event) return;
    this.send(['AUTH', event]);
    setTimeout(() => {
      if (this.resubscribe) {
        this.resubscribe = false;
        this.subscribe();
      }
      if (this.authPending && this.sent.has(this.authPending)) this.send(['EVENT', this.sent.get(this.authPending)]);
      this.authPending = null;
    }, 1000);
  }

  close() {
    this.closed = true;
    clearTimeout(this.timer);
    if (this.ws) {
      const ws = this.ws;
      this.ws = null;
      try {
        ws.close();
      } catch (e) {
        // already closed
      }
    }
  }
}

class RelayPool extends EventEmitter {
  // filter(): the REQ filter to keep open; signAuth(template): a signed AUTH event
  constructor({filter, signAuth}) {
    super();
    this.filter = filter;
    this.signAuth = signAuth;
    this.relays = new Map();
  }

  // Connect to exactly these relays
  set(urls) {
    const wanted = new Set(urls);
    for (const [url, relay] of this.relays) {
      if (!wanted.has(url)) {
        relay.close();
        this.relays.delete(url);
      }
    }
    for (const url of wanted) if (!this.relays.has(url)) this.relays.set(url, new Relay(this, url));
  }

  // Send the filter again (after it changed)
  resubscribe() {
    for (const relay of this.relays.values()) relay.subscribe();
  }

  publish(event, urls) {
    for (const url of urls || this.relays.keys()) {
      const relay = this.relays.get(url);
      if (relay) relay.publish(event);
    }
  }

  status() {
    return [...this.relays.values()].map(r => ({url: r.url, status: r.status, error: r.status === 'open' ? '' : r.error}));
  }

  close() {
    for (const relay of this.relays.values()) relay.close();
    this.relays.clear();
  }
}

module.exports = {RelayPool};
