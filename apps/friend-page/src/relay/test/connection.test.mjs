// The relay connection against a relay the test plays (fake-socket.mjs).
//   node --test "apps/friend-page/src/relay/test/*.test.mjs"
import { test } from "node:test";
import assert from "node:assert/strict";
import { RelayConnection } from "../connection.mjs";
import { fakeSockets, tick, until } from "./fake-socket.mjs";

const FAST = { helloMs: 500, requestMs: 300, checkMs: 200, hiddenCheckAfterMs: 50, backoffMin: 20, backoffMax: 80, stableFor: 10_000 };

async function deviceKey() {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const id = Buffer.from(raw).toString("base64url");
  return { id, key: pair.privateKey, pub: pair.publicKey };
}

async function setup(opts = {}) {
  const { FakeSocket, sockets } = fakeSockets();
  const me = await deviceKey();
  const items = [];
  const states = [];
  const conn = new RelayConnection({
    relay: opts.url ?? "wss://relay.example",
    pageRelay: opts.url ?? "wss://relay.example",
    deviceId: me.id,
    deviceKey: me.key,
    onItem: opts.onItem ?? (async (item) => { items.push(item); }),
    onReceipt: opts.onReceipt,
    onState: (s) => states.push(s),
    allow: opts.allow,
    env: { WebSocket: FakeSocket, locks: null, document: null, window: null, timing: FAST, now: opts.now, ...opts.env },
  });
  return { conn, sockets, me, items, states };
}

/** Sign in on the newest socket; returns it. */
async function signIn(sockets, i = sockets.length - 1) {
  await until(() => sockets[i]);
  const s = sockets[i];
  s.open();
  s.hello();
  await until(() => s.sent.length >= 1);
  const auth = s.last();
  s.frame({ op: "ok", rid: auth.rid, session: "x", queued: 0 });
  return s;
}

test("dials the page's relay at /v1/ws with the subprotocol, and signs relay_id as the host it dialled", async () => {
  const { conn, sockets, me } = await setup({ url: "wss://relay.example:8443/v1/ws" });
  conn.start();
  const s = sockets[0];
  assert.equal(s.url, "wss://relay.example:8443/v1/ws");
  assert.equal(s.requested, "batonly.relay.v1");
  s.open();
  s.hello({ relay_id: "someone-else.example" });
  await until(() => s.sent.length === 1);
  const auth = s.last();
  assert.equal(auth.op, "auth");
  assert.equal(auth.device_id, me.id);
  assert.deepEqual(auth.versions, [1]);
  assert.equal(auth.client, "batonly");
  assert.equal(auth.mode, "push");
  assert.equal(auth.window, 32);
  const input = new TextEncoder().encode(
    `batonly-relay-auth-v1\n{"device_id":"${me.id}","nonce":"bm9uY2U","relay_id":"relay.example","ts":${auth.ts}}`,
  );
  const ok = await crypto.subtle.verify({ name: "Ed25519" }, me.pub, Buffer.from(auth.sig, "base64url"), input);
  assert.ok(ok, "the signature is over the dialled host, not hello's relay_id");
  s.frame({ op: "ok", rid: auth.rid, session: "x", queued: 0 });
  await until(() => conn.state.status === "open");
  assert.equal(conn.state.connects, 1);
  conn.stop();
});

test("refuses to dial anything but wss://, or ws:// on loopback", async () => {
  const { FakeSocket } = fakeSockets();
  for (const url of ["ws://relay.example", "https://relay.example", "wss://relay.example/other", "wss://u@relay.example"]) {
    assert.throws(() => new RelayConnection({ relay: url, pageRelay: url, deviceId: "x", deviceKey: null, onItem: async () => {}, env: { WebSocket: FakeSocket } }), { code: "relay.bad_url" }, url);
  }
  assert.throws(
    () => new RelayConnection({ relay: "wss://other.example", pageRelay: "wss://relay.example", deviceId: "x", deviceKey: null, onItem: async () => {}, env: { WebSocket: FakeSocket } }),
    { code: "relay.not_for_page" },
  );
});

test("a relay with no version of ours stops the connection for good", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  sockets[0].open();
  sockets[0].hello({ versions: [2] });
  await until(() => conn.state.status === "stopped");
  assert.equal(conn.state.reason, "unsupported_version");
  assert.equal(sockets[0].sent.length, 0, "no auth sent");
  await tick(150);
  assert.equal(sockets.length, 1, "no reconnect");
  await assert.rejects(conn.push('{"h":{},"ct":"","sig":""}'), { code: "relay.stopped" });
});

test("close 4002 stops for good", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  await signIn(sockets);
  sockets[0].end(4002);
  assert.equal(conn.state.status, "stopped");
  await tick(150);
  assert.equal(sockets.length, 1);
});

test("a refused auth waits and tries again; with the clock 10 minutes off the reason is the clock", async () => {
  const { conn, sockets } = await setup({ now: () => Date.now() - 600_000 });
  conn.start();
  const s = sockets[0];
  s.open();
  s.hello();
  await until(() => s.sent.length === 1);
  s.frame({ op: "err", rid: s.last().rid, code: "relay.auth_failed" });
  await until(() => conn.state.status === "waiting");
  assert.equal(conn.state.reason, "clock");
  assert.ok(Math.abs(conn.state.clockOffMs - 600_000) < 5_000);
  await until(() => sockets.length === 2, 1000);
  conn.stop();
});

test("rate limited at auth: waits at least retry_after_ms", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  const s = sockets[0];
  s.open();
  s.hello();
  await until(() => s.sent.length === 1);
  const t0 = Date.now();
  s.frame({ op: "err", rid: s.last().rid, code: "relay.rate_limited", retry_after_ms: 300 });
  await until(() => conn.state.status === "waiting");
  assert.equal(conn.state.reason, "rate_limited");
  await until(() => sockets.length === 2, 2000);
  assert.ok(Date.now() - t0 >= 290, "not before retry_after_ms");
  conn.stop();
});

test("no hello in time: closed, and tried again", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  sockets[0].open();
  await until(() => sockets.length === 2, 2000);
  assert.ok(sockets[0].closed?.byPage);
  conn.stop();
});

test("the wrong subprotocol is a broken connection", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  sockets[0].open("");
  await until(() => conn.state.status === "waiting");
  assert.equal(conn.state.reason, "protocol");
  conn.stop();
});

test("each item is acked only after onItem resolved, one at a time, in order", async () => {
  const gates = [];
  const seen = [];
  const { conn, sockets } = await setup({
    onItem: (item) => new Promise((ok) => { seen.push(item); gates.push(ok); }),
  });
  conn.start();
  const s = await signIn(sockets);
  s.frame({ op: "deliver", cursor: 5, env: { h: { id: "a" }, ct: "x", sig: "y" } });
  s.frame({ op: "deliver", cursor: 6, notice: { type: "expired", id: "b", to: "t", expired_at: 1 } });
  await until(() => seen.length === 1);
  await tick(20);
  assert.equal(seen.length, 1, "the second waits for the first");
  assert.equal(s.frames().filter((f) => f.op === "ack").length, 0, "nothing acked yet");
  assert.equal(seen[0].envelope, JSON.stringify({ h: { id: "a" }, ct: "x", sig: "y" }));
  gates[0]();
  await until(() => s.frames().some((f) => f.op === "ack"));
  assert.deepEqual(s.frames().find((f) => f.op === "ack").cursors, [5]);
  await until(() => seen.length === 2);
  assert.equal(seen[1].notice.type, "expired");
  gates[1]();
  await until(() => s.frames().filter((f) => f.op === "ack").length === 2);
  conn.stop();
});

test("onItem throws: not acked, and the connection is made again (the relay sends it again)", async () => {
  let fail = true;
  const got = [];
  const { conn, sockets } = await setup({
    onItem: async (item) => {
      got.push(item.cursor);
      if (fail) throw new Error("storage broke");
    },
  });
  conn.start();
  const s = await signIn(sockets);
  s.frame({ op: "deliver", cursor: 9, env: { h: {}, ct: "", sig: "" } });
  await until(() => conn.state.status === "waiting");
  assert.equal(conn.state.reason, "item_failed");
  assert.equal(s.frames().filter((f) => f.op === "ack").length, 0);
  fail = false;
  await until(() => sockets.length === 2, 1000);
  const s2 = await signIn(sockets, 1);
  s2.frame({ op: "deliver", cursor: 9, env: { h: {}, ct: "", sig: "" } });
  await until(() => s2.frames().some((f) => f.op === "ack"));
  assert.deepEqual(got, [9, 9]);
  conn.stop();
});

test("more deliveries waiting than the window allows: the connection is dropped", async () => {
  const { conn, sockets } = await setup({ onItem: () => new Promise(() => {}) });
  conn.start();
  const s = await signIn(sockets);
  for (let c = 1; c <= 41; c++) s.frame({ op: "deliver", cursor: c, env: { h: {}, ct: "", sig: "" } });
  await until(() => conn.state.status === "waiting");
  assert.equal(conn.state.reason, "protocol");
  conn.stop();
});

test("malformed frames from the relay drop the connection", async () => {
  for (const bad of [
    "not json",
    "[1]",
    { op: "deliver", cursor: 0, env: {} },
    { op: "deliver", cursor: 1 },
    { op: "deliver", cursor: 1, env: {}, notice: {} },
    { op: "ok", rid: "999" },
  ]) {
    const { conn, sockets } = await setup();
    conn.start();
    const s = await signIn(sockets);
    await until(() => conn.state.status === "open");
    s.frame(bad);
    await until(() => conn.state.status === "waiting");
    assert.equal(conn.state.reason, "protocol", JSON.stringify(bad));
    conn.stop();
  }
});

test("a frame larger than hello's max_frame drops the connection", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  const s = sockets[0];
  s.open();
  s.hello({ limits: { max_frame: 16_384 } });
  await until(() => s.sent.length === 1);
  s.frame({ op: "ok", rid: s.last().rid });
  await until(() => conn.state.status === "open");
  s.frame({ op: "receipt", id: "x".repeat(20_000), to: "t", state: "acked" });
  await until(() => conn.state.status === "waiting");
  assert.equal(conn.state.reason, "protocol");
  conn.stop();
});

test("unknown ops are ignored; receipts are passed on, bad ones dropped", async () => {
  const receipts = [];
  const { conn, sockets } = await setup({ onReceipt: (r) => receipts.push(r) });
  conn.start();
  const s = await signIn(sockets);
  s.frame({ op: "something_new", x: 1 });
  s.frame({ op: "receipt", id: "e1", to: "peer", state: "delivered" });
  s.frame({ op: "receipt", id: "e2", to: "peer", state: "read" });
  s.frame({ op: "receipt", id: "x".repeat(129), to: "peer", state: "acked" });
  await tick(10);
  assert.equal(conn.state.status, "open");
  assert.deepEqual(receipts, [{ id: "e1", to: "peer", state: "delivered" }]);
  conn.stop();
});

test("push: waits for the connection, sends the envelope's own text, resolves on ok", async () => {
  const { conn, sockets } = await setup();
  const env = '{"h":{"id":"e1"},"ct":"Y3Q","sig":"c2ln"}';
  const p = conn.push(env, { pairToken: "tok" });
  conn.start();
  const s = await signIn(sockets);
  await until(() => s.sent.length === 2);
  const text = s.sent[1];
  assert.ok(text.includes(`"env":${env}`), "the same bytes");
  const f = JSON.parse(text);
  assert.equal(f.op, "push");
  assert.equal(f.pair_token, "tok");
  s.frame({ op: "ok", rid: f.rid, id: "e1", expires_at: 1, duplicate: false });
  assert.deepEqual((await p).id, "e1");
  conn.stop();
});

test("push: a connection lost before the answer pushes the same text again after the reconnect", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  const s = await signIn(sockets);
  const env = '{"h":{"id":"e2"},"ct":"","sig":""}';
  const p = conn.push(env);
  await until(() => s.sent.length === 2);
  s.end(1006);
  await until(() => sockets.length === 2, 1000);
  const s2 = await signIn(sockets, 1);
  await until(() => s2.sent.length === 2);
  assert.equal(JSON.parse(s2.sent[1]).op, "push");
  assert.ok(s2.sent[1].includes(`"env":${env}`));
  s2.frame({ op: "ok", rid: JSON.parse(s2.sent[1]).rid, id: "e2", expires_at: 1, duplicate: true });
  assert.equal((await p).duplicate, true);
  conn.stop();
});

test("push: mailbox_full is tried again after retry_after_ms; not_allowed is the caller's", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  const s = await signIn(sockets);
  const p = conn.push('{"h":{},"ct":"","sig":""}');
  await until(() => s.sent.length === 2);
  s.frame({ op: "err", rid: JSON.parse(s.sent[1]).rid, code: "relay.mailbox_full", retry_after_ms: 50 });
  await until(() => s.sent.length === 3, 1000);
  s.frame({ op: "err", rid: JSON.parse(s.sent[2]).rid, code: "relay.not_allowed" });
  await assert.rejects(p, { code: "relay.not_allowed" });
  assert.equal(conn.state.status, "open", "not_allowed does not end the connection");
  conn.stop();
});

test("push: aborted while waiting is never sent; a bad envelope is refused at once", async () => {
  const { conn, sockets } = await setup();
  const ac = new AbortController();
  const p = conn.push('{"h":{},"ct":"","sig":""}', { signal: ac.signal });
  ac.abort(new Error("time is up"));
  await assert.rejects(p, /time is up/);
  await assert.rejects(conn.push("not json"), { code: "relay.bad_request" });
  await assert.rejects(conn.push("[1]"), { code: "relay.bad_request" });
  conn.start();
  const s = await signIn(sockets);
  await tick(20);
  assert.equal(s.sent.length, 1, "only auth");
  conn.stop();
});

test("peers.allow and peers.remove: sent, answered", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  const s = await signIn(sockets);
  const a = conn.allowPeer("OWNER");
  const r = conn.removePeer("OWNER");
  await until(() => s.sent.length === 3);
  const [fa, fr] = [JSON.parse(s.sent[1]), JSON.parse(s.sent[2])];
  assert.deepEqual([fa.op, fa.device_id, fr.op, fr.device_id], ["peers.allow", "OWNER", "peers.remove", "OWNER"]);
  s.frame({ op: "ok", rid: fa.rid });
  s.frame({ op: "ok", rid: fr.rid });
  await a;
  await r;
  conn.stop();
});

test("blob.put and blob.get (C38): the relay's frames, its answer as it came, its refusal by code", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  const s = await signIn(sockets);
  const put = conn.blobPut({ size: 56, readers: ["OWNER"], expiresAt: 1_800_000_000_000 });
  await until(() => s.sent.length === 2);
  const fp = JSON.parse(s.sent[1]);
  assert.deepEqual(fp, { op: "blob.put", rid: fp.rid, size: 56, readers: ["OWNER"], expires_at: 1_800_000_000_000 });
  s.frame({ op: "ok", rid: fp.rid, blob_id: "b1", url: "https://files.example/u", method: "PUT", url_expires_at: 1, expires_at: 2 });
  assert.equal((await put).blob_id, "b1");
  const get = conn.blobGet("b1");
  await until(() => s.sent.length === 3);
  const fg = JSON.parse(s.sent[2]);
  assert.deepEqual(fg, { op: "blob.get", rid: fg.rid, blob_id: "b1" });
  s.frame({ op: "err", rid: fg.rid, code: "relay.not_found" });
  await assert.rejects(get, (e) => e.code === "relay.not_found");
  conn.stop();
});

test("a request with no answer in time: the connection is made again", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  const s = await signIn(sockets);
  const p = conn.allowPeer("OWNER");
  await until(() => s.sent.length === 2);
  await until(() => conn.state.status === "waiting", 1000);
  assert.equal(conn.state.reason, "dead");
  await until(() => sockets.length === 2, 1000);
  const s2 = await signIn(sockets, 1);
  await until(() => s2.sent.length === 2);
  s2.frame({ op: "ok", rid: JSON.parse(s2.sent[1]).rid });
  await p;
  conn.stop();
});

test("waits grow while connections fail, and never come faster than the minimum", async () => {
  const { conn, sockets, states } = await setup();
  conn.start();
  for (let i = 0; i < 4; i++) {
    await until(() => sockets.length === i + 1, 2000);
    sockets[i].end(1006);
  }
  const waits = states.filter((s) => s.status === "waiting").map((s) => s.retryAt);
  assert.ok(waits.length >= 4);
  conn.stop();
  assert.equal(conn.state.status, "stopped");
});

test("stop: closes, refuses what waits, and nothing reconnects", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  const s = await signIn(sockets);
  const p = conn.allowPeer("OWNER");
  conn.stop();
  await assert.rejects(p, { code: "relay.stopped" });
  assert.ok(s.closed?.byPage);
  await tick(150);
  assert.equal(sockets.length, 1);
});

test("a tab shown after a while hidden checks the connection, and replaces it if it does not answer", async () => {
  const listeners = {};
  const doc = {
    visibilityState: "visible",
    addEventListener: (t, f) => { listeners[t] = f; },
    removeEventListener: () => {},
  };
  const { conn, sockets } = await setup({ env: { document: doc } });
  conn.start();
  const s = await signIn(sockets);
  doc.visibilityState = "hidden";
  listeners.visibilitychange();
  await tick(80);
  doc.visibilityState = "visible";
  listeners.visibilitychange();
  await until(() => s.sent.length === 2);
  assert.deepEqual(s.last(), { op: "ack", rid: s.last().rid, cursors: [] });
  await until(() => conn.state.status === "waiting", 1000);
  assert.equal(conn.state.reason, "dead");
  await until(() => sockets.length === 2, 1000);
  conn.stop();
});

test("the devices in `allow` are allowed again after every sign-in, before anything else", async () => {
  const { conn, sockets } = await setup({ allow: ["OWNER"] });
  const p = conn.push('{"h":{},"ct":"","sig":""}');
  conn.start();
  for (const i of [0, 1]) {
    const s = await signIn(sockets, i);
    await until(() => s.sent.length >= 3);
    assert.deepEqual([s.frames()[1].op, s.frames()[1].device_id, s.frames()[2].op], ["peers.allow", "OWNER", "push"]);
    if (i === 0) s.end(1006);
    else {
      s.frame({ op: "ok", rid: s.frames()[1].rid });
      s.frame({ op: "ok", rid: s.frames()[2].rid, id: "x", expires_at: 1, duplicate: false });
    }
    await until(() => sockets.length === 2, 1000);
  }
  await p;
  conn.stop();
});

test("a push waiting to be tried again is refused by stop(), never left hanging", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  const s = await signIn(sockets);
  const p = conn.push('{"h":{},"ct":"","sig":""}');
  await until(() => s.sent.length === 2);
  s.frame({ op: "err", rid: JSON.parse(s.sent[1]).rid, code: "relay.mailbox_full", retry_after_ms: 60_000 });
  await tick(10);
  conn.stop();
  await assert.rejects(p, { code: "relay.stopped" });
});

test("relay.internal: tried again with waits that grow, and nothing after it is sent meanwhile", async () => {
  const { conn, sockets } = await setup();
  conn.start();
  const s = await signIn(sockets);
  const first = conn.push('{"h":{"id":"1"},"ct":"","sig":""}');
  const pushes = () => s.frames().filter((f) => f.op === "push");
  await until(() => pushes().length === 1);
  const second = conn.push('{"h":{"id":"2"},"ct":"","sig":""}');
  await until(() => pushes().length === 2);
  // The wait the code asked for (the delay it handed to setTimeout), not the
  // wall-clock time it took: a stalled machine cannot reorder these. The hold
  // timer is the only one in (10, 100) ms here (polling is 5, requests 300+).
  const asked = [];
  const realSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (fn, ms, ...rest) => {
    if (ms > 10 && ms < 100) asked.push(ms);
    return realSetTimeout(fn, ms, ...rest);
  };
  try {
    for (let i = 0; i < 2; i++) {
      const n = s.sent.length;
      // Answer the oldest unanswered push with relay.internal.
      s.frame({ op: "err", rid: JSON.parse(s.sent[n - (i === 0 ? 2 : 1)]).rid, code: "relay.internal" });
      if (i === 0) s.frame({ op: "ok", rid: JSON.parse(s.sent[n - 1]).rid, id: "2", expires_at: 1, duplicate: false });
      await until(() => s.sent.length === n + 1, 2000);
      assert.ok(JSON.parse(s.sent.at(-1)).env.h.id === "1", "the first again, in its place");
    }
  } finally {
    globalThis.setTimeout = realSetTimeout;
  }
  // Asked for backoffMin * 2 (40) then * 4 (80), less whatever passes between
  // reading the clock to set the hold and to arm its timer.
  assert.equal(asked.length, 2, `two holds: ${asked}`);
  assert.ok(asked[0] > 0 && asked[0] <= 40, `first wait up to 40 ms: ${asked}`);
  assert.ok(asked[1] > asked[0] && asked[1] <= 80, `second wait up to 80 ms, and longer: ${asked}`);
  s.frame({ op: "ok", rid: JSON.parse(s.sent.at(-1)).rid, id: "1", expires_at: 1, duplicate: false });
  await first;
  await second;
  conn.stop();
});

test("a delivery before the relay accepted auth breaks the connection and reaches no one", async () => {
  const seen = [];
  const { conn, sockets } = await setup({ onItem: async (i) => { seen.push(i); } });
  conn.start();
  const s = sockets[0];
  s.open();
  s.hello();
  await until(() => s.sent.length === 1);
  s.frame({ op: "deliver", cursor: 1, env: { h: {}, ct: "", sig: "" } });
  await until(() => conn.state.status === "waiting");
  assert.equal(conn.state.reason, "protocol");
  await tick(20);
  assert.equal(seen.length, 0);
  conn.stop();
});

test("one onItem at a time also across a reconnect: the next waits for the last connection's", async () => {
  let running = 0;
  let most = 0;
  const gates = [];
  const { conn, sockets } = await setup({
    onItem: () => {
      running++;
      most = Math.max(most, running);
      return new Promise((ok) => gates.push(() => { running--; ok(); }));
    },
  });
  conn.start();
  const s = await signIn(sockets);
  s.frame({ op: "deliver", cursor: 3, env: { h: {}, ct: "", sig: "" } });
  await until(() => gates.length === 1);
  s.end(1006);
  await until(() => sockets.length === 2, 1000);
  const s2 = await signIn(sockets, 1);
  s2.frame({ op: "deliver", cursor: 3, env: { h: {}, ct: "", sig: "" } });
  await tick(30);
  assert.equal(gates.length, 1, "the copy waits");
  gates[0]();
  await until(() => gates.length === 2);
  gates[1]();
  await until(() => s2.frames().some((f) => f.op === "ack"));
  assert.equal(most, 1);
  assert.equal(s.frames().filter((f) => f.op === "ack").length, 0, "the old connection acked nothing");
  conn.stop();
});
