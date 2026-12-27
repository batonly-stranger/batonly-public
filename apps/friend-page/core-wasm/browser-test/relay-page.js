// The relay connection (C31, #1432) in a real browser, against a local relay
// (relay-run.mjs drives it). CI only; nothing here ships.
//
// A small stand-in for what C32 and C33 do around the connection: a device
// key the page cannot export and the core's key ring, kept in this origin's
// IndexedDB; each envelope opened with the core under one Web Lock across
// tabs, its receiver state and what it said stored in one transaction before
// onItem resolves (so before the ack). C32's FriendKey.open does this in the
// page itself.
import { loadCore, CoreError, toB64u } from "../../src/lib/core/core.js";
import { RelayConnection } from "../../src/relay/connection.mjs";
import { relayUrlFor } from "../../src/relay/allowed.mjs";

const DB = "c31-test";
const OPEN_LOCK = "c31-test-open";

function db() {
  return new Promise((ok, no) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore("kv");
    r.onsuccess = () => ok(r.result);
    r.onerror = () => no(r.error);
  });
}
async function get(key) {
  const d = await db();
  try {
    return await new Promise((ok, no) => {
      const r = d.transaction("kv").objectStore("kv").get(key);
      r.onsuccess = () => ok(r.result);
      r.onerror = () => no(r.error);
    });
  } finally {
    d.close();
  }
}
/** Write several keys in one transaction. */
async function put(entries) {
  const d = await db();
  try {
    await new Promise((ok, no) => {
      const t = d.transaction("kv", "readwrite");
      for (const [k, v] of Object.entries(entries)) t.objectStore("kv").put(v, k);
      t.oncomplete = () => ok();
      t.onerror = () => no(t.error);
      t.onabort = () => no(t.error);
    });
  } finally {
    d.close();
  }
}

let core;
let me;
let conn;
let owner;
let failAfterCommit = 0;
const states = [];

async function init({ ownerId }) {
  owner = ownerId;
  core = await loadCore(fetch("../../src/lib/core/batonly_core.wasm"));
  me = await get("identity");
  if (!me) {
    const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    const id = toB64u(await crypto.subtle.exportKey("raw", pair.publicKey));
    const { statement, stored } = await core.newKeyWith(pair.privateKey, { device_id: id, now: Date.now() });
    me = { id, key: pair.privateKey, statement, stored };
    await put({ identity: me, log: [], replays: 0, refusals: [], notices: [] });
  } else {
    core.call("ring_load", { device_id: me.id, stored: me.stored });
  }
  return { id: me.id, statement: me.statement };
}

async function onItem(item) {
  if (item.notice) {
    await put({ notices: [...((await get("notices")) ?? []), item.notice] });
    return;
  }
  await navigator.locks.request(OPEN_LOCK, async () => {
    const state = (await get("receiver")) ?? null;
    let opened;
    try {
      opened = core.call("open", { device_id: me.id, envelope: item.envelope, paired: [owner], state, now: Date.now() });
    } catch (e) {
      if (!(e instanceof CoreError)) throw e;
      // Refused: dropped and acked (envelope.md § Receiving). A replay is the
      // normal result of a delivery made again.
      if (e.code === "envelope.replay") await put({ replays: ((await get("replays")) ?? 0) + 1 });
      else await put({ refusals: [...((await get("refusals")) ?? []), e.code] });
      return;
    }
    const log = (await get("log")) ?? [];
    await put({ receiver: opened.state, log: [...log, opened.payload.body.n] });
  });
  if (failAfterCommit > 0) {
    // Stored, then the tab "crashes" before the ack: the relay sends it again.
    failAfterCommit--;
    throw new Error("test: stop after the commit, before the ack");
  }
}

function connect({ relay, pageRelay, nowOffsetMs = 0 }) {
  conn = new RelayConnection({
    relay,
    pageRelay,
    deviceId: me.id,
    deviceKey: me.key,
    onItem,
    onState: (s) => states.push(s),
    // The owner may push to this device: allowed again after every sign-in (N12).
    allow: [owner],
    env: nowOffsetMs ? { now: () => Date.now() + nowOffsetMs } : {},
  });
  conn.start();
}

async function status() {
  return {
    state: conn?.state ?? null,
    statuses: states.map((s) => s.status),
    reasons: states.map((s) => s.reason).filter(Boolean),
    log: (await get("log")) ?? [],
    replays: (await get("replays")) ?? 0,
    refusals: (await get("refusals")) ?? [],
  };
}

function refusesOtherRelay(pageRelay) {
  const out = [];
  for (const link of ["wss://relay.example/v1/ws", pageRelay.replace("127.0.0.1", "localhost")]) {
    try {
      relayUrlFor(link, pageRelay);
      out.push(`accepted ${link}`);
    } catch (e) {
      out.push(e.code);
    }
  }
  return out;
}

window.c31 = {
  init,
  connect,
  status,
  stop: () => conn?.stop(),
  failNextAfterCommit: () => {
    failAfterCommit = 1;
  },
  refusesOtherRelay,
};
window.__ready = true;
