// Test doubles for the list (C33): a window with an address bar and history, a store in memory, an owner channel,
// and timers moved by hand. No packages; the DOM is key/test/fake-dom.mjs.
import { makeDocument } from '../../key/test/fake-dom.mjs';

const b64u = (s) => Buffer.from(s, 'utf8').toString('base64url');

// The example invite link of docs/protocol/examples/pairing-payload.invite.valid.json, with times that suit a test.
export const OWNER_DEVICE = '_BgVrUQAQABSoFL7u3fE4uRoh1nd585rFQanIXZMFt4';
export const PAGE_RELAY = 'wss://relay.batonly.ai';
export function payload(over = {}) {
  return {
    v: 3,
    type: 'batonly-pair',
    versions: [1],
    relay: 'wss://relay.batonly.ai/v1/ws',
    device_id: OWNER_DEVICE,
    enc_pk: 'dqQ5It1NQE-3Cn8BWWfa8OLYs6W2GFxecgRvj3WeZVc',
    secret: 'vyZWNGbWkn-kScEMscg6Nwg3FcYX55c5vrAgZuQKWew',
    expires_at: '2026-12-16T12:00:00Z',
    name: 'Sam',
    features: ['blob.v1'],
    ...over,
  };
}
export const NOW = Date.parse('2026-12-15T12:00:00Z');
export const hashOf = (p) => `#${b64u(JSON.stringify(p))}`;

export function makeWin({ hash = '', visible = true, prerendering = false } = {}) {
  const doc = makeDocument();
  const listeners = new Map();
  doc.visibilityState = visible ? 'visible' : 'hidden';
  doc.prerendering = prerendering;
  doc.addEventListener = (t, f) => { if (!listeners.has(t)) listeners.set(t, new Set()); listeners.get(t).add(f); };
  doc.removeEventListener = (t, f) => listeners.get(t)?.delete(f);
  doc.fire = (t) => { for (const f of [...(listeners.get(t) ?? [])]) f({ type: t }); };
  doc.listenerCount = () => [...listeners.values()].reduce((n, s) => n + s.size, 0);
  const log = [];
  const location = { pathname: '/', search: '', hash, get href() { return `https://pair.batonly.ai${this.pathname}${this.search}${this.hash}`; } };
  const history = {
    state: { mine: 1 },
    replaceState(state, _title, url) {
      log.push(['replaceState', url]);
      this.state = state;
      const u = new URL(url, 'https://pair.batonly.ai');
      location.pathname = u.pathname;
      location.search = u.search;
      location.hash = u.hash;
    },
  };
  const root = doc.createElement('main');
  doc.body.append(root);
  return { win: { document: doc, location, history }, doc, root, log };
}

export function makeStore(initial = {}, log = []) {
  const data = new Map(Object.entries(initial));
  const gone = new Set();
  return {
    data,
    log,
    async get(n) { return structuredClone(data.get(n)); },
    async getMany(ns) { return Object.fromEntries(ns.map((n) => [n, structuredClone(data.get(n))])); },
    async put(records) {
      for (const [k, v] of Object.entries(records)) {
        log.push(['put', k, v === undefined ? 'delete' : 'write']);
        if (v === undefined) data.delete(k);
        else data.set(k, structuredClone(v));
      }
    },
    onGone(f) { gone.add(f); return () => gone.delete(f); },
    goneNow() { for (const f of gone) f(); },
  };
}

/** `openStore` as key/store.mjs has it: null with no database unless `create`. */
export function storeOpener(store, { exists = true } = {}) {
  let made = exists;
  const calls = [];
  const fn = async (opts = {}) => {
    calls.push(opts);
    if (!made && !opts.create) return null;
    made = true;
    return store;
  };
  fn.calls = calls;
  return fn;
}

export function makeChannel() {
  const sent = [];
  const subs = new Set();
  const opened = [];
  let stopped = false;
  return {
    sent,
    opened,
    get stopped() { return stopped; },
    open(args) {
      opened.push(args);
      return {
        send: (m) => sent.push(m),
        subscribe: (f) => { subs.add(f); return () => subs.delete(f); },
        stop: () => { stopped = true; },
      };
    },
    emit(m) { for (const f of [...subs]) f(structuredClone(m)); },
  };
}

export function makeClock(start = NOW) {
  let t = start;
  let id = 0;
  const timers = new Map();
  return {
    now: () => t,
    setTimer(fn, ms) { const k = ++id; timers.set(k, { at: t + ms, fn }); return k; },
    clearTimer(k) { timers.delete(k); },
    pending: () => timers.size,
    advance(ms) {
      t += ms;
      for (const [k, x] of [...timers].sort((a, b) => a[1].at - b[1].at)) {
        if (x.at <= t && timers.has(k)) { timers.delete(k); x.fn(); }
      }
    },
  };
}

export const CARDS_MSG = {
  type: 'cards',
  ownerName: 'Sam',
  cards: [
    { id: 'trip-plan', title: 'Plan a trip', sentence: [{ text: 'Plan a trip.' }] },
    { id: 'summarise', title: 'Summarise a document', sentence: [{ text: 'Summarise.' }] },
  ],
  somethingElse: true,
};
export const ON = { type: 'presence', reachable: true, sharingOn: true, paused: false, ownerName: 'Sam' };
export const OFF = { type: 'presence', reachable: false, sharingOn: true, paused: false, ownerName: 'Sam' };
export const SHARING_OFF = { type: 'presence', reachable: true, sharingOn: false, paused: false, ownerName: 'Sam' };

export const flush = () => new Promise((r) => setImmediate(r));

/** Every element under `root`, in order. */
export const all = (root) => root.all();
export const byClass = (root, c) => root.all().filter((n) => (n.getAttribute('class') ?? '').split(' ').includes(c));
export const one = (root, c) => byClass(root, c)[0] ?? null;
