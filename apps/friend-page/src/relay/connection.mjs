// The friend's page's connection to the relay (C31, #1432): sign in, keep the
// connection open, reconnect, and catch up on what waited. The app's client
// (crates/batonly-relay-client) does not run in a browser, so this is the same
// protocol (docs/protocol/relay.md) written again for the page, with the
// app's values (settings.mjs).
//
// - Sign-in: `hello`, then `auth` signed with the device key, a WebCrypto
//   Ed25519 key the page cannot export (N8). `relay_id` is the host the page
//   dialled, never the one in `hello`.
// - Keeping it open: the relay pings a browser connection every 30 s and the
//   browser answers by itself (N12); the page sends nothing for it. A tab
//   shown again after a while hidden checks that its connection still
//   answers, and makes a new one if not.
// - Reconnecting: after any close, with the app's waits (backoff.mjs), at
//   least the relay's `retry_after_ms`. Only a relay that speaks no version
//   of ours, or `stop()`, ends it for good.
// - Catching up: the relay keeps what waits in the device's mailbox and sends
//   it after each sign-in (push mode). Each item goes to `onItem`, one at a
//   time, and is acked only after `onItem` resolved: `onItem` opens the
//   envelope and stores the result first (envelope.md § Receiving, step 11).
//   If it throws, the item is not acked; the connection is made again and
//   the relay sends it again. A copy that arrives again after its first copy
//   was stored is refused by `open` as `envelope.replay`; `onItem` drops it
//   and resolves, and it is acked.
// - One tab: the relay keeps one connection per device and closes the older
//   one (4009). Every tab of the page has the same device key, so one tab at
//   a time holds the connection, under a Web Lock. The tab the friend is
//   looking at takes it; when that tab closes, another takes it over.
// - Sending: `push` keeps each envelope until the relay took it, and pushes
//   the same text again after a reconnect (the relay de-dups by id). It
//   keeps it only while the page is open: the caller keeps what it sealed
//   until `push` resolved (envelope.md § Delivery semantics).
//
// Only the relay this build is for is dialled: the constructor refuses any
// other with `relay.not_for_page` (allowed.mjs, N12).

import {
  AUTH_CONTEXT, BACKOFF_MAX_MS, BACKOFF_MIN_MS, CHECK_WAIT_MS, CLIENT_NAME, CLOCK_SKEW_MS, DEFAULT_MAX_FRAME,
  DELIVERY_SLACK, HELLO_WAIT_MS, HIDDEN_CHECK_AFTER_MS, MAX_RETRY_AFTER_MS, MIN_MAX_FRAME, RECEIPT_ID_MAX,
  RELAY_LOCK, REQUEST_WAIT_MS, STABLE_FOR_MS, SUBPROTOCOL, VERSIONS, WAKE_GAP_MS, WINDOW,
} from "./settings.mjs";
import { relayIdOf, relayUrlFor } from "./allowed.mjs";
import { Backoff } from "./backoff.mjs";
import { RelayError } from "./errors.mjs";

const encoder = new TextEncoder();

/** Relay answers after which the same request is sent again, after `retry_after_ms` or a wait. */
const RETRY_LATER = new Set(["relay.mailbox_full", "relay.rate_limited", "relay.internal", "relay.unavailable"]);

/** Close codes (relay.md § Close codes) the state names. */
const CLOSE_REASON = new Map([
  [4001, "auth_failed"],
  [4002, "unsupported_version"],
  [4008, "rate_limited"],
  [4009, "replaced"],
  [1011, "relay_error"],
  [1012, "relay_restarting"],
]);

/**
 * @typedef {{status: "idle"|"other_tab"|"connecting"|"open"|"waiting"|"stopped",
 *   reason: string|null, retryAt: number|null, clockOffMs: number|null, connects: number}} RelayState
 *
 * `status`:
 * - `other_tab`: another tab of the page holds the connection.
 * - `connecting`: dialling and signing in.
 * - `open`: signed in; what waited is arriving, then new items as they come.
 * - `waiting`: the connection ended or could not be made; another try at
 *   `retryAt`. `reason`: `unreachable` (no answer, or the relay refused the
 *   page's address, which a page cannot tell apart), `auth_failed`, `clock`
 *   (auth_failed with the page's clock more than 5 minutes from the
 *   relay's), `rate_limited`, `replaced`, `relay_error`, `relay_restarting`,
 *   `protocol`, `dead` (no answer in time), `item_failed` (onItem threw).
 * - `stopped`: for good. `reason`: `stopped` (stop() was called) or
 *   `unsupported_version` (this page is too old for the relay).
 * `clockOffMs`: relay clock minus page clock at the last `hello`.
 * `connects`: sign-ins so far, for tests and logs.
 */

export class RelayConnection {
  #url;
  #relayId;
  #deviceId;
  #deviceKey;
  #onItem;
  #onReceipt;
  #onState;
  #allow;
  #WebSocket;
  #now;
  #locks;
  #doc;
  #win;
  #timing;
  #backoff;

  /** @type {RelayState} */
  #state = { status: "idle", reason: null, retryAt: null, clockOffMs: null, connects: 0 };
  #ws = null;
  #gen = 0;
  #upAt = 0;
  #nextRid = 1;
  #maxFrame = DEFAULT_MAX_FRAME;
  /** Requests not yet answered, in the order sent: rid -> request. */
  #inflight = new Map();
  /** Requests waiting for a connection, oldest first. */
  #queue = [];
  #items = Promise.resolve();
  #unacked = 0;
  #retryTimer = null;
  #lastAttemptAt = -Infinity;
  /** Nothing is sent before this time: a request the relay asked to send later holds the ones after it. */
  #holdUntil = 0;
  #holdTimer = null;
  #notBefore = 0;
  #helloTimer = null;
  #leader = false;
  #lockAbort = null;
  #leadAttempt = null;
  #releaseLock = null;
  #hiddenAt = null;
  #listeners = [];
  #stopped = false;

  /**
   * @param {object} o
   * @param {string} o.relay the relay of the pair (the link's `relay`)
   * @param {string} o.pageRelay the relay this build of the page is for; any other is refused
   *   (`relay.not_for_page`, allowed.mjs), and the address dialled is made from this one
   * @param {string} o.deviceId this browser's device ID
   * @param {CryptoKey} o.deviceKey its Ed25519 key (signs `auth` only)
   * @param {(item: {cursor: number, envelope?: string, notice?: object}) => Promise<void>} o.onItem
   *   resolves once the item is dealt with and stored; then it is acked
   * @param {(r: {id: string, to: string, state: string}) => void} [o.onReceipt] the relay's word, best effort
   * @param {(s: RelayState) => void} [o.onState]
   * @param {string[]} [o.allow] devices to `peers.allow` after every sign-in (the owner's computer: N12,
   *   the relay may have cleaned this device's allowlist while it was away)
   * @param {object} [o.env] for tests: WebSocket, now, random, locks, document, window, timing
   */
  constructor({
    relay, pageRelay, deviceId, deviceKey, onItem, onReceipt = () => {}, onState = () => {}, allow = [], env = {},
  }) {
    this.#url = relayUrlFor(relay, pageRelay);
    this.#relayId = relayIdOf(this.#url);
    this.#deviceId = deviceId;
    this.#deviceKey = deviceKey;
    this.#onItem = onItem;
    this.#onReceipt = onReceipt;
    this.#onState = onState;
    this.#allow = allow.map(String);
    this.#WebSocket = env.WebSocket ?? globalThis.WebSocket;
    this.#now = env.now ?? (() => Date.now());
    this.#locks = env.locks !== undefined ? env.locks : (globalThis.navigator?.locks ?? null);
    this.#doc = env.document !== undefined ? env.document : (globalThis.document ?? null);
    this.#win = env.window !== undefined ? env.window : (globalThis.window ?? null);
    this.#timing = {
      helloMs: HELLO_WAIT_MS, requestMs: REQUEST_WAIT_MS, checkMs: CHECK_WAIT_MS,
      hiddenCheckAfterMs: HIDDEN_CHECK_AFTER_MS,
      backoffMin: BACKOFF_MIN_MS, backoffMax: BACKOFF_MAX_MS, stableFor: STABLE_FOR_MS,
      ...env.timing,
    };
    this.#backoff = new Backoff({
      min: this.#timing.backoffMin, max: this.#timing.backoffMax, stableFor: this.#timing.stableFor,
      random: env.random,
    });
  }

  /** @returns {RelayState} */
  get state() {
    return { ...this.#state };
  }

  /** Start: take the connection for this tab when it may, and keep it. */
  start() {
    if (this.#stopped || this.#state.status !== "idle") return;
    this.#listen();
    this.#takeLead(this.#visible());
  }

  /** End for good: close, give the connection to another tab, refuse what waits. */
  stop() {
    if (this.#stopped) return;
    this.#shutdown("stopped", new RelayError("relay.stopped", "the connection was stopped"));
  }

  /** End for good: nothing is dialled again, every request still waiting is refused with `err`. */
  #shutdown(reason, err) {
    this.#stopped = true;
    for (const [t, type, f] of this.#listeners) t.removeEventListener(type, f);
    this.#listeners = [];
    this.#lockAbort?.abort();
    this.#dropSocket(reason);
    this.#giveUpLead();
    clearTimeout(this.#retryTimer);
    clearTimeout(this.#holdTimer);
    // #dropSocket put the in-flight requests that may be sent again back in the queue.
    for (const r of this.#queue) r.reject(err);
    this.#queue = [];
    this.#setState({ status: "stopped", reason, retryAt: null });
  }

  /**
   * Push an envelope (its JSON text, as the core's sealWith returns it).
   * Resolves with the relay's `ok` (`{id, expires_at, duplicate}`) once the
   * relay took it. Waits for a connection, and pushes the same text again
   * after a reconnect or a `relay.mailbox_full`, `relay.rate_limited`,
   * `relay.internal` or `relay.unavailable` answer. Rejects with the relay's code on any other refusal
   * (`relay.not_allowed`, `relay.clock_skew`: seal again, ...), and with the
   * signal's reason when it is aborted: a push already sent may still have
   * reached the relay.
   * @param {string} envelope
   * @param {{signal?: AbortSignal, pairToken?: string}} [o]
   */
  push(envelope, { signal, pairToken } = {}) {
    let env = null;
    try {
      env = typeof envelope === "string" ? JSON.parse(envelope) : null;
    } catch {
      // not JSON
    }
    if (!isObject(env)) {
      return Promise.reject(new RelayError("relay.bad_request", "the envelope is not an object"));
    }
    // The envelope's own text goes into the frame, so a retry pushes the same bytes.
    const tail = pairToken === undefined ? "" : `,"pair_token":${JSON.stringify(String(pairToken))}`;
    return this.#request("push", (rid) => `{"op":"push","rid":${JSON.stringify(rid)},"env":${envelope}${tail}}`, {
      signal, again: true,
    });
  }

  /** `peers.allow`: let `deviceId` push to this device. Sent again after a reconnect. */
  allowPeer(deviceId, { signal } = {}) {
    return this.#request("peers.allow", plain("peers.allow", { device_id: String(deviceId) }), { signal, again: true });
  }

  /**
   * `blob.put` (relay.md § Blobs): an upload slot for `size` sealed bytes, readable by `readers`, kept until
   * `expiresAt` (ms; the relay clamps it, 7 days at most for a page). Resolves with the relay's `ok`
   * (`{blob_id, url, method, url_expires_at, expires_at}`); the URL is a credential: never log or store it.
   * Rejects with the relay's code (`relay.too_large`, `relay.quota_exceeded`, `relay.not_allowed`, ...).
   */
  blobPut({ size, readers, expiresAt }, { signal } = {}) {
    // Never sent again by itself: a second slot would be a second file at the relay, and a wait for the rate would hold
    // every push behind it. The caller decides (a pass with a file is refused, and the friend passes it again).
    return this.#request("blob.put", plain("blob.put", { size, readers: [...readers].map(String), expires_at: expiresAt }), {
      signal, again: false,
    });
  }

  /** `blob.get`: a download address for a file this device may read (`{url, url_expires_at, size, expires_at}`). */
  blobGet(blobId, { signal } = {}) {
    return this.#request("blob.get", plain("blob.get", { blob_id: String(blobId) }), { signal, again: false });
  }

  /** `blob.delete`: an uploaded file no pass carries. */
  blobDelete(blobId, { signal } = {}) {
    return this.#request("blob.delete", plain("blob.delete", { blob_id: String(blobId) }), { signal, again: false });
  }

  /** `peers.remove`: stop `deviceId` pushing to this device. Sent again after a reconnect. */
  removePeer(deviceId, { signal } = {}) {
    return this.#request("peers.remove", plain("peers.remove", { device_id: String(deviceId) }), { signal, again: true });
  }

  // ---- tabs ---------------------------------------------------------------

  #visible() {
    return !this.#doc || this.#doc.visibilityState !== "hidden";
  }

  #listen() {
    const on = (t, type, f) => {
      if (!t?.addEventListener) return;
      t.addEventListener(type, f);
      this.#listeners.push([t, type, f]);
    };
    on(this.#doc, "visibilitychange", () => {
      if (this.#visible()) this.#shown();
      else this.#hiddenAt = this.#now();
    });
    on(this.#win, "online", () => this.#wake());
    on(this.#win, "pageshow", (e) => {
      if (e.persisted) this.#shown();
    });
  }

  /** The tab is shown: take the connection from another tab, and check this one still answers. */
  #shown() {
    const hiddenFor = this.#hiddenAt === null ? Infinity : this.#now() - this.#hiddenAt;
    this.#hiddenAt = null;
    if (this.#stopped) return;
    if (!this.#leader) {
      this.#takeLead(true);
      return;
    }
    if (this.#state.status === "open" && hiddenFor >= this.#timing.hiddenCheckAfterMs) this.#check();
    else this.#wake();
  }

  /** Become the tab that holds the connection: at once (`steal`) when shown, else when the lock is free. */
  #takeLead(steal) {
    if (!this.#locks) {
      this.#leader = true;
      this.#connect();
      return;
    }
    // A wait of our own still pending is given up: this request replaces it.
    this.#lockAbort?.abort();
    this.#lockAbort = null;
    const attempt = { granted: false };
    let opts;
    if (steal) {
      opts = { steal: true };
    } else {
      this.#lockAbort = new AbortController();
      opts = { signal: this.#lockAbort.signal };
    }
    if (!this.#leader) this.#setState({ status: "other_tab", reason: null, retryAt: null });
    this.#locks
      .request(RELAY_LOCK, opts, () => {
        if (this.#stopped) return undefined;
        attempt.granted = true;
        this.#leadAttempt = attempt;
        this.#leader = true;
        this.#lockAbort = null;
        this.#connect();
        return new Promise((release) => {
          this.#releaseLock = release;
        });
      })
      .catch(() => {
        // Not granted (a wait given up for a steal of our own, or stop()),
        // or granted and then stolen by a tab the friend opened or looked at.
        if (attempt.granted && this.#leadAttempt === attempt) this.#lostLead();
      });
  }

  /** Another tab took the connection: close ours and wait for the lock again. */
  #lostLead() {
    if (!this.#leader) return;
    this.#leader = false;
    this.#leadAttempt = null;
    const release = this.#releaseLock;
    this.#releaseLock = null;
    release?.();
    this.#dropSocket("other_tab");
    clearTimeout(this.#retryTimer);
    if (this.#stopped) return;
    this.#takeLead(false);
  }

  #giveUpLead() {
    this.#leader = false;
    this.#leadAttempt = null;
    const release = this.#releaseLock;
    this.#releaseLock = null;
    release?.();
  }

  // ---- the connection -----------------------------------------------------

  /** Try again now if waiting (the tab was shown, the network came back), but not before the relay's retry_after. */
  #wake() {
    if (this.#stopped || !this.#leader || this.#state.status !== "waiting") return;
    if (this.#now() < this.#notBefore || this.#now() - this.#lastAttemptAt < WAKE_GAP_MS) return;
    clearTimeout(this.#retryTimer);
    this.#connect();
  }

  #connect() {
    if (this.#stopped || !this.#leader || this.#ws) return;
    clearTimeout(this.#retryTimer);
    const gen = ++this.#gen;
    this.#lastAttemptAt = this.#now();
    this.#setState({ status: "connecting", reason: null, retryAt: null });
    let ws;
    try {
      ws = new this.#WebSocket(this.#url, SUBPROTOCOL);
    } catch {
      this.#ended(gen, "unreachable", 0, 0);
      return;
    }
    this.#ws = ws;
    this.#nextRid = 1;
    this.#maxFrame = DEFAULT_MAX_FRAME;
    this.#unacked = 0;
    // #items is not started over: an onItem of the last connection still running finishes before the next starts.
    const ctx = { gen, hello: false, authed: false, floor: 0, reason: null };
    this.#helloTimer = setTimeout(() => this.#fail(gen, "dead"), this.#timing.helloMs);
    ws.onopen = () => {
      if (gen !== this.#gen) return;
      if (ws.protocol !== SUBPROTOCOL) this.#fail(gen, "protocol");
    };
    ws.onmessage = (e) => {
      if (gen !== this.#gen) return;
      if (typeof e.data !== "string") {
        this.#fail(gen, "protocol");
        return;
      }
      this.#frame(ctx, e.data);
    };
    ws.onerror = () => {};
    ws.onclose = (e) => {
      if (gen !== this.#gen) return;
      if (e.code === 4002) {
        this.#finalStop("unsupported_version");
        return;
      }
      const reason = ctx.reason ?? CLOSE_REASON.get(e.code) ?? "unreachable";
      this.#ended(gen, reason, ctx.floor, ctx.authed ? this.#now() - this.#upAt : 0);
    };
  }

  /** Close the socket of connection `gen` as broken; its close starts the wait. */
  #fail(gen, reason, floor = 0) {
    if (gen !== this.#gen || !this.#ws) return;
    const up = this.#state.status === "open" ? this.#now() - this.#upAt : 0;
    this.#dropSocket(reason);
    this.#ended(gen, reason, floor, up, true);
  }

  /** Close the socket now, quietly; in-flight requests that may be sent again go back to the queue. */
  #dropSocket(why) {
    clearTimeout(this.#helloTimer);
    const ws = this.#ws;
    this.#ws = null;
    this.#gen++;
    if (ws) {
      ws.onopen = ws.onmessage = ws.onclose = null;
      try {
        ws.close(1000, String(why).slice(0, 60));
      } catch {
        // already closing
      }
    }
    const back = [];
    for (const r of this.#inflight.values()) {
      clearTimeout(r.timer);
      if (r.again) back.push(r);
      else r.reject(new RelayError("relay.closed", "the connection closed before the answer"));
    }
    this.#inflight.clear();
    this.#queue = [...back.sort((a, b) => a.seq - b.seq), ...this.#queue];
  }

  /** Connection `gen` ended: wait, then connect again. */
  #ended(gen, reason, floor, upMs, alreadyDropped = false) {
    if (!alreadyDropped) {
      if (gen !== this.#gen) return;
      this.#dropSocket(reason);
    }
    if (this.#stopped || !this.#leader) return;
    this.#backoff.connectionEnded(upMs);
    const wait = this.#backoff.wait(floor);
    const retryAt = this.#now() + wait;
    this.#notBefore = this.#now() + floor;
    this.#setState({ status: "waiting", reason, retryAt });
    clearTimeout(this.#retryTimer);
    this.#retryTimer = setTimeout(() => this.#connect(), wait);
  }

  #finalStop(reason) {
    this.#shutdown(reason, new RelayError("relay.unsupported_version", "the relay speaks no version of this page"));
  }

  #frame(ctx, text) {
    if (text.length > this.#maxFrame || (text.length * 3 > this.#maxFrame && encoder.encode(text).length > this.#maxFrame)) {
      this.#fail(ctx.gen, "protocol");
      return;
    }
    let f;
    try {
      f = JSON.parse(text);
    } catch {
      this.#fail(ctx.gen, "protocol");
      return;
    }
    if (!isObject(f) || typeof f.op !== "string") {
      this.#fail(ctx.gen, "protocol");
      return;
    }
    if (!ctx.hello) {
      if (f.op !== "hello") {
        this.#fail(ctx.gen, "protocol");
        return;
      }
      ctx.hello = true;
      void this.#hello(ctx, f);
      return;
    }
    if (!ctx.authed && (f.op === "deliver" || f.op === "receipt")) {
      // Nothing is taken before the relay accepted this device's auth.
      this.#fail(ctx.gen, "protocol");
      return;
    }
    switch (f.op) {
      case "ok":
      case "err":
        this.#answer(ctx, f);
        return;
      case "deliver":
        this.#deliver(ctx, f);
        return;
      case "receipt":
        this.#receipt(f);
        return;
      default:
        // An op this page does not know: later relays may add some.
        return;
    }
  }

  async #hello(ctx, h) {
    const versions = Array.isArray(h.versions) ? h.versions : [];
    if (typeof h.nonce !== "string" || !Number.isSafeInteger(h.time)) {
      this.#fail(ctx.gen, "protocol");
      return;
    }
    if (!versions.some((v) => VERSIONS.includes(v))) {
      this.#finalStop("unsupported_version");
      return;
    }
    const mf = isObject(h.limits) ? h.limits.max_frame : undefined;
    if (Number.isSafeInteger(mf) && mf >= MIN_MAX_FRAME) this.#maxFrame = mf;
    const ts = Math.round(this.#now());
    this.#setState({ clockOffMs: h.time - ts });
    let sig;
    try {
      // JSON.stringify of an object whose keys are in order, with strings
      // and a safe integer, is its JCS form (RFC 8785).
      const body = JSON.stringify({ device_id: this.#deviceId, nonce: h.nonce, relay_id: this.#relayId, ts });
      const input = encoder.encode(`${AUTH_CONTEXT}\n${body}`);
      sig = toB64u(await crypto.subtle.sign({ name: "Ed25519" }, this.#deviceKey, input));
    } catch {
      this.#fail(ctx.gen, "auth_failed");
      return;
    }
    if (ctx.gen !== this.#gen) return;
    clearTimeout(this.#helloTimer);
    const auth = {
      device_id: this.#deviceId, ts, versions: [...VERSIONS], client: CLIENT_NAME, mode: "push", window: WINDOW, sig,
    };
    this.#send(ctx, {
      op: "auth", text: plain("auth", auth), again: false, seq: 0,
      resolve: () => {
        ctx.authed = true;
        this.#upAt = this.#now();
        this.#setState({ status: "open", reason: null, retryAt: null, connects: this.#state.connects + 1 });
        // First, before what waits: a push to the owner needs nothing of it, but what the owner sends does.
        for (const id of this.#allow) {
          this.#send(ctx, {
            op: "peers.allow", text: plain("peers.allow", { device_id: id }), again: false, seq: 0,
            resolve: () => {}, reject: () => {},
          });
        }
        this.#flush(ctx);
      },
      reject: (e) => {
        if (e.code === "relay.unsupported_version") {
          ctx.reason = "unsupported_version";
          this.#finalStop("unsupported_version");
          return;
        }
        if (e.code === "relay.auth_failed") {
          ctx.reason = Math.abs(this.#state.clockOffMs ?? 0) > CLOCK_SKEW_MS ? "clock" : "auth_failed";
        } else if (e.code === "relay.rate_limited") {
          ctx.reason = "rate_limited";
        } else if (e.code !== "relay.closed") {
          ctx.reason = "auth_failed";
        }
        ctx.floor = retryFloor(e);
        this.#fail(ctx.gen, ctx.reason ?? "unreachable", ctx.floor);
      },
    });
  }

  /** Send what waits, in order. */
  #flush(ctx) {
    if (this.#now() < this.#holdUntil) return;
    while (this.#queue.length && ctx.gen === this.#gen && this.#state.status === "open") {
      const r = this.#queue.shift();
      if (r.signal?.aborted) {
        r.reject(r.signal.reason);
        continue;
      }
      this.#send(ctx, r);
    }
  }

  #send(ctx, r) {
    const rid = String(this.#nextRid++);
    r.timer = setTimeout(() => this.#fail(ctx.gen, "dead"), r.waitMs ?? this.#timing.requestMs);
    this.#inflight.set(rid, r);
    try {
      this.#ws.send(r.text(rid));
    } catch {
      this.#fail(ctx.gen, "unreachable");
    }
  }

  #request(op, text, { signal, again, waitMs }) {
    if (this.#stopped) return Promise.reject(new RelayError("relay.stopped", "the connection was stopped"));
    if (signal?.aborted) return Promise.reject(signal.reason);
    return new Promise((resolve, reject) => {
      const r = { op, text, again, signal, waitMs, seq: this.#nextSeq(), resolve, reject, timer: null };
      const settle = (f) => (v) => {
        signal?.removeEventListener("abort", onAbort);
        f(v);
      };
      r.resolve = settle(resolve);
      r.reject = settle(reject);
      const onAbort = () => {
        this.#queue = this.#queue.filter((q) => q !== r);
        // One already sent keeps its place: its answer still arrives in order, and is dropped.
        r.again = false;
        r.resolve = r.reject = () => {};
        reject(signal.reason);
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      this.#queue.push(r);
      if (this.#state.status === "open" && this.#ws) this.#flush({ gen: this.#gen });
    });
  }

  #seq = 0;
  #nextSeq() {
    return ++this.#seq;
  }

  #answer(ctx, f) {
    const first = this.#inflight.keys().next();
    // The relay answers in the order it was asked.
    if (first.done || f.rid !== first.value) {
      this.#fail(ctx.gen, "protocol");
      return;
    }
    const r = this.#inflight.get(first.value);
    this.#inflight.delete(first.value);
    clearTimeout(r.timer);
    if (f.op === "ok") {
      r.resolve(f);
      return;
    }
    const code = typeof f.code === "string" ? f.code : "relay.internal";
    const err = new RelayError(code, typeof f.message === "string" ? f.message : "", {
      retryAfterMs: Number.isSafeInteger(f.retry_after_ms) ? f.retry_after_ms : null,
    });
    if (r.again && r.op !== "auth" && RETRY_LATER.has(code)) {
      // Not taken this time: the same request again, in its place, after the
      // relay's wait or a wait that doubles with each try; nothing after it
      // is sent before then (relay.md § push: stop flushing, retry later).
      r.tries = (r.tries ?? 0) + 1;
      const grown = Math.min(this.#timing.backoffMin * 2 ** r.tries, this.#timing.backoffMax);
      this.#hold(Math.max(retryFloor(err), grown));
      this.#queue.push(r);
      this.#queue.sort((a, b) => a.seq - b.seq);
      return;
    }
    r.reject(err);
  }

  #hold(ms) {
    this.#holdUntil = Math.max(this.#holdUntil, this.#now() + ms);
    clearTimeout(this.#holdTimer);
    this.#holdTimer = setTimeout(() => {
      // A timer can fire a millisecond before Date.now() reaches the hold; then
      // #flush would send nothing and nothing would wake it again.
      if (this.#now() < this.#holdUntil) {
        this.#hold(0);
        return;
      }
      if (this.#state.status === "open" && this.#ws) this.#flush({ gen: this.#gen });
    }, Math.max(0, this.#holdUntil - this.#now()));
  }

  #deliver(ctx, f) {
    const hasEnv = isObject(f.env);
    const hasNotice = isObject(f.notice);
    if (!Number.isSafeInteger(f.cursor) || f.cursor < 1 || hasEnv === hasNotice) {
      this.#fail(ctx.gen, "protocol");
      return;
    }
    if (++this.#unacked > WINDOW + DELIVERY_SLACK) {
      this.#fail(ctx.gen, "protocol");
      return;
    }
    const item = hasEnv ? { cursor: f.cursor, envelope: JSON.stringify(f.env) } : { cursor: f.cursor, notice: f.notice };
    this.#items = this.#items.then(async () => {
      if (ctx.gen !== this.#gen) return;
      try {
        await this.#onItem(item);
      } catch {
        // Not stored: not acked. The relay sends it again on the next connection.
        this.#fail(ctx.gen, "item_failed");
        return;
      }
      if (ctx.gen !== this.#gen) return;
      this.#unacked--;
      this.#send(ctx, {
        op: "ack", text: plain("ack", { cursors: [item.cursor] }), again: false, seq: 0,
        resolve: () => {}, reject: () => {},
      });
    });
  }

  #receipt(f) {
    const ok = (s) => typeof s === "string" && s.length > 0 && s.length <= RECEIPT_ID_MAX;
    if (!ok(f.id) || !ok(f.to) || (f.state !== "delivered" && f.state !== "acked")) return;
    try {
      this.#onReceipt({ id: f.id, to: f.to, state: f.state });
    } catch {
      // the receiver's problem; the connection goes on
    }
  }

  /** Check that an open connection still answers: an empty `ack`, which the relay answers at once. */
  #check() {
    const gen = this.#gen;
    if (!this.#ws) return;
    this.#send({ gen }, {
      op: "ack", text: plain("ack", { cursors: [] }), again: false, seq: 0, waitMs: this.#timing.checkMs,
      resolve: () => {}, reject: () => {},
    });
  }

  #setState(patch) {
    this.#state = { ...this.#state, ...patch };
    try {
      this.#onState({ ...this.#state });
    } catch {
      // a listener's own problem
    }
  }
}

function plain(op, body) {
  return (rid) => JSON.stringify({ op, rid, ...body });
}

function isObject(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function retryFloor(e) {
  const ms = e?.retryAfterMs;
  return Number.isSafeInteger(ms) && ms > 0 ? Math.min(ms, MAX_RETRY_AFTER_MS) : 0;
}

function toB64u(buf) {
  const u8 = new Uint8Array(buf);
  let s = "";
  for (const b of u8) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
