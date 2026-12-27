// The friend's key (C32, #1433) with the real core: made, kept, loaded again, rotated, opened one at a time, and
// forgotten. The steps run in each browser as separate page loads in one browser context (key-page.js, driven by
// run.mjs), so "after a reload" is a real reload with the real IndexedDB and Web Locks; and in Node
// (node-check.mjs) in one process, with a store in memory standing in for IndexedDB.
//
// env: { load(name) -> bytes, openStore({create}), wipe(), locks, scratch: {get(k), set(k, v)}, dbNames()?,
//        setMark(), marked() }: the "forget pending" mark, the real one (store.mjs) in the browsers
// Each step returns nothing; it records [{name, ok, note?}] through `check`.

import { loadCore, CoreError, toB64u, fromB64u } from "../../src/lib/core/core.js";
import { FriendKey, KeyError } from "../../src/key/friend-key.mjs";
import { finishForget, forgetBrowser } from "../../src/key/forget.mjs";
import { askToKeep } from "../../src/key/persist.mjs";
import { DB_NAME, KEY_UPDATE_TTL_S, LEAVE_TTL_S } from "../../src/key/settings.mjs";

const DAY = 86_400_000;

export function codeOf(e) {
  return e instanceof CoreError || e instanceof KeyError ? e.code : `threw ${e && e.message}`;
}

async function codeOfAsync(f) {
  try {
    await f();
    return "ok";
  } catch (e) {
    return codeOf(e);
  }
}

// The owner's side, for the test only: an exportable key kept in the scratch store so a later page can use it.
async function makeOwner(env, now) {
  const core = await loadCore(env.load("ship"));
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const id = toB64u(await crypto.subtle.exportKey("raw", pair.publicKey));
  const { statement, stored } = await core.newKeyWith(pair.privateKey, { device_id: id, now });
  env.scratch.set("owner", JSON.stringify({ id, pkcs8: toB64u(await crypto.subtle.exportKey("pkcs8", pair.privateKey)), stored, state: null }));
  return { core, id, key: pair.privateKey, statement };
}

async function loadOwner(env) {
  const saved = JSON.parse(env.scratch.get("owner"));
  const core = await loadCore(env.load("ship"));
  const key = await crypto.subtle.importKey("pkcs8", fromB64u(saved.pkcs8), { name: "Ed25519" }, false, ["sign"]);
  const { statement } = core.call("ring_load", { device_id: saved.id, stored: saved.stored });
  return { core, id: saved.id, key, statement, saved };
}

function ownerOpens(env, owner, envelope, friendId, now) {
  const out = owner.core.call("open", { device_id: owner.id, envelope, paired: [friendId], state: owner.saved?.state ?? null, now });
  if (owner.saved) {
    owner.saved.state = out.state;
    env.scratch.set("owner", JSON.stringify(owner.saved));
  }
  return out;
}

const ownerSeal = (owner, friend, seq, now, body = { n: seq }) => owner.core.sealWith(owner.key, {
  from: owner.id, to: friend.id, recipient_enc_pk: friend.enc_pk, ts: now, ttl: 3600,
  payload: { seq, type: "card.update", body },
});

/** Step "make": a browser with no keys makes them. */
export async function stepMake(env, check) {
  await env.wipe();
  check("make: no store before the keys", (await env.openStore({ create: false })) === null);
  if (env.dbNames) check("make: opening did not make a database", !(await env.dbNames()).includes(DB_NAME));
  const now = Date.now();
  const core = await loadCore(env.load("ship"));
  const store = await env.openStore({ create: true });
  const { friendKey, statement } = await FriendKey.create({ core, store, locks: env.locks, now });
  check("make: the statement is the device's", core.call("statement_verify", { statement, device_id: friendKey.deviceId }).kid === statement.kid);
  check("make: a second make is refused", (await codeOfAsync(() => FriendKey.create({ core, store, locks: env.locks, now }))) === "key.exists");
  const kept = await store.get("identity");
  check("make: the device key is kept as a CryptoKey", kept.key instanceof CryptoKey && kept.key.type === "private");
  check("make: the device key cannot be copied", kept.key.extractable === false);
  for (const fmt of ["pkcs8", "jwk", "raw"]) {
    check(`make: export (${fmt}) refused`, await crypto.subtle.exportKey(fmt, kept.key).then(() => false, () => true));
  }
  check("make: the ring is kept as the core's text", typeof (await store.get("ring")).stored === "string");

  const owner = await makeOwner(env, now);
  const friend = { id: friendKey.deviceId, enc_pk: statement.enc_pk, statement };
  env.scratch.set("friend", JSON.stringify(friend));
  const e1 = await ownerSeal(owner, friend, 1, now);
  env.scratch.set("e1", e1);
  const opened = await friendKey.open({ envelope: e1, paired: [owner.id], now });
  check("make: the friend opens the owner's envelope", opened.payload.body.n === 1 && !("state" in opened));
  check("make: the state is stored", (await store.get("receiver")).state !== null);
  const kept2 = await askToKeep();
  check("make: asking to keep the data answers yes or no", typeof kept2 === "boolean", `persist: ${kept2}`);
}

/** Step "reload": a new page load finds the same keys. */
export async function stepReload(env, check) {
  const store = await env.openStore({ create: false });
  check("reload: the store is there", store !== null);
  const core = await loadCore(env.load("ship"));
  const friendKey = await FriendKey.load({ core, store, locks: env.locks });
  const friend = JSON.parse(env.scratch.get("friend"));
  check("reload: the same device", friendKey.deviceId === friend.id);
  const kept = await store.get("identity");
  for (const fmt of ["pkcs8", "jwk", "raw"]) {
    check(`reload: export (${fmt}) still refused`, await crypto.subtle.exportKey(fmt, kept.key).then(() => false, () => true));
  }
  const owner = await loadOwner(env);
  const now = Date.now();
  check("reload: a replay of the first envelope is refused (the state was kept)",
    (await codeOfAsync(() => friendKey.open({ envelope: env.scratch.get("e1"), paired: [owner.id], now }))) === "envelope.replay");
  const e2 = await ownerSeal(owner, friend, 2, now);
  check("reload: the next envelope opens", (await friendKey.open({ envelope: e2, paired: [owner.id], now })).seq.status === "next");

  // The friend seals to the owner with the kept key: seq 1, then 2, kept across calls.
  const s1 = await friendKey.seal({ to: owner.id, recipient_enc_pk: owner.statement.enc_pk, type: "a2a.request", body: { hi: 1 }, ttl: 3600, now });
  const s2 = await friendKey.seal({ to: owner.id, recipient_enc_pk: owner.statement.enc_pk, type: "a2a.request", body: { hi: 2 }, ttl: 3600, now });
  const o1 = ownerOpens(env, owner, s1, friend.id, now);
  const o2 = ownerOpens(env, owner, s2, friend.id, now);
  check("reload: the owner opens what the friend sealed", o1.payload.body.hi === 1 && o2.payload.body.hi === 2);
  check("reload: seq counts per peer", o1.payload.seq === 1 && o2.payload.seq === 2);

  // The 30-day change: not due today; due after 30 days, sent to the owner, who takes it.
  const today = await friendKey.maintain({ now });
  check("rotation: nothing to do today", !today.rotated && !today.sent);
  const later = now + 30 * DAY + 60_000;
  const pushed = [];
  const failingPush = async () => { throw new Error("relay.unreachable"); };
  const failed = await friendKey.maintain({ now: later, owner: { device_id: owner.id, enc_pk: owner.statement.enc_pk }, push: failingPush });
  check("rotation: a failed send is kept for later", failed.rotated && !failed.sent);
  const waiting = await store.get("key-update");
  check("rotation: the new key and its statement were stored together", waiting && waiting.envelope && (await store.get("ring")).stored !== undefined);
  const r = await friendKey.maintain({ now: later, owner: { device_id: owner.id, enc_pk: owner.statement.enc_pk }, push: async (e) => { pushed.push(e); } });
  check("rotation: no second change at once, the waiting statement is sent", !r.rotated && r.sent && pushed.length === 1);
  check("rotation: the retry pushes the same bytes", pushed[0] === waiting.envelope);
  check("rotation: nothing waits after the relay took it", (await store.get("key-update")) === undefined);
  // A kept update older than 14 minutes is sealed anew (the relay refuses one more than 15 minutes old).
  const ringBefore = await store.get("ring");
  await store.put({ "key-update": { statement: waiting.statement, envelope: waiting.envelope, sealed_at: later } });
  const resent = [];
  const r2 = await friendKey.sendKeyUpdate({ owner: { device_id: owner.id, enc_pk: owner.statement.enc_pk }, push: async (e) => { resent.push(e); }, now: later + 20 * 60_000 });
  check("rotation: an old kept update is sealed anew", r2 && resent.length === 1 && resent[0] !== waiting.envelope && (await store.get("ring")).stored === ringBefore.stored);
  const again = ownerOpens(env, owner, resent[0], friend.id, later + 20 * 60_000);
  check("rotation: the new one carries the same statement", again.payload.type === "identity.update" && again.payload.body.enc_key.kid === waiting.statement.kid);
  const upd = ownerOpens(env, owner, pushed[0], friend.id, later);
  check("rotation: identity.update, 7 days", upd.payload.type === "identity.update" && upd.header.ttl === KEY_UPDATE_TTL_S, `ttl ${upd.header.ttl}`);
  const took = owner.core.call("statement_check_update", { statement: upd.payload.body.enc_key, device_id: friend.id, pinned: friend.statement });
  check("rotation: the owner takes the new statement", "newer" in took);
  check("rotation: the friend's current statement is the one sent", (await friendKey.statement({ now: later })).kid === upd.payload.body.enc_key.kid);
  const newFriend = { id: friend.id, enc_pk: upd.payload.body.enc_key.enc_pk };
  const e3 = await ownerSeal(owner, newFriend, 3, later);
  check("rotation: an envelope to the new key opens", (await friendKey.open({ envelope: e3, paired: [owner.id], now: later })).payload.body.n === 3);
  const e4 = await ownerSeal(owner, friend, 4, now);
  check("rotation: the old key still opens for its 14 days", (await friendKey.open({ envelope: e4, paired: [owner.id], now: now + 1000 })).payload.body.n === 4);
  const pr = await friendKey.maintain({ now: later + 15 * DAY });
  check("rotation: the old key goes after 14 days", pr.pruned >= 1 && !pr.rotated);

  // For the race: one envelope, sealed now, to the key that is current now.
  env.scratch.set("race", await ownerSeal(owner, newFriend, 5, later + 15 * DAY));
  env.scratch.set("raceNow", String(later + 15 * DAY));
  env.scratch.set("ownerId", owner.id);
}

/** Step "race": run in two tabs at once; each opens the same envelope. One may open it; the other gets a replay. */
export async function stepRace(env, check, tab) {
  const store = await env.openStore({ create: false });
  const core = await loadCore(env.load("ship"));
  const friendKey = await FriendKey.load({ core, store, locks: env.locks });
  const got = await codeOfAsync(() => friendKey.open({ envelope: env.scratch.get("race"), paired: [env.scratch.get("ownerId")], now: Number(env.scratch.get("raceNow")) }));
  check(`race ${tab}: opened or refused as a replay`, got === "ok" || got === "envelope.replay", got);
  return got;
}

/** Step "watch": a second tab holds the keys and waits; `gone()` resolves when another tab forgets. */
export async function stepWatch(env) {
  const store = await env.openStore({ create: false });
  const core = await loadCore(env.load("ship"));
  let told;
  const gone = new Promise((ok) => { told = ok; });
  const friendKey = await FriendKey.load({ core, store, locks: env.locks, onForgotten: () => told() });
  return { friendKey, gone };
}

/** Step "forget": the push to the relay hangs; after the wait the wipe runs all the same. */
export async function stepForget(env, check, { waitMs = 2000 } = {}) {
  const store = await env.openStore({ create: false });
  const core = await loadCore(env.load("ship"));
  const friendKey = await FriendKey.load({ core, store, locks: env.locks });
  const owner = await loadOwner(env);
  let pushed = 0;
  let removePeer = 0;
  let signal;
  let leaving;
  const relay = {
    push: (e, o) => { pushed++; signal = o.signal; leaving = e; return new Promise(() => {}); },
    removePeer: async () => { removePeer++; },
  };
  const t0 = Date.now();
  const out = await forgetBrowser({ friendKey, owner: { device_id: owner.id, enc_pk: owner.statement.enc_pk }, relay, waitMs, wipe: env.wipe, mark: env.setMark, locks: env.locks });
  check("forget: the mark was written first", out.marked === true);
  check("forget: the mark is gone with the rest", !(await env.marked()));
  check("forget: no other store was left", Array.isArray(out.left) && out.left.length === 0, JSON.stringify(out.left));
  check("forget: the hung push ran out of time and was stopped", out.told === false && signal.aborted && Date.now() - t0 >= waitMs - 5);
  check("forget: one push, no retry", pushed === 1 && removePeer === 0);
  const left = owner.core.call("open", { device_id: owner.id, envelope: leaving, paired: [friendKey.deviceId], state: null, now: Date.now() });
  check("forget: the message was pair.remove {}, 7 days", left.payload.type === "pair.remove" && JSON.stringify(left.payload.body) === "{}" && left.header.ttl === LEAVE_TTL_S);
  check("forget: the keys are dropped", friendKey.forgotten && (await codeOfAsync(() => friendKey.statement())) === "key.forgotten");
  check("forget: the core holds no ring", (() => { try { core.call("ring_status", { device_id: friendKey.deviceId, now: Date.now() }); return false; } catch (e) { return codeOf(e) === "key.no_ring"; } })());
  check("forget: no store left", (await env.openStore({ create: false })) === null);
  if (env.dbNames) check("forget: no database left in this browser", (await env.dbNames()).length === 0, (await env.dbNames()).join());
  if (env.localCount) check("forget: localStorage is empty", env.localCount() === 0);
  return out;
}

/** In Node: a forget whose push fails at once, with the real core. */
export async function stepForgetFailing(env, check) {
  const store = await env.openStore({ create: false });
  const core = await loadCore(env.load("ship"));
  const friendKey = await FriendKey.load({ core, store, locks: env.locks });
  const relay = { push: async () => { throw new Error("relay.unreachable"); }, removePeer: async () => {} };
  const out = await forgetBrowser({ friendKey, owner: { device_id: "x".repeat(43), enc_pk: (await loadOwner(env)).statement.enc_pk }, relay, wipe: env.wipe, mark: env.setMark, locks: env.locks });
  check("forget (push fails): wiped all the same", out.told === false && (await env.openStore({ create: false })) === null);
}

/** Step "after": a new page load finds nothing, and does not make an empty store. */
export async function stepAfter(env, check) {
  check("after: no store", (await env.openStore({ create: false })) === null);
  check("after: load finds no keys", (await FriendKey.load({ core: await loadCore(env.load("ship")), store: null, locks: env.locks })) === null);
  if (env.dbNames) check("after: still no database", !(await env.dbNames()).includes(DB_NAME));
}


/**
 * Step "forget-cut": Forget starts, and the tab is closed while the tell waits (run.mjs closes it as soon as this
 * returns; the push never answers and the wait is a minute). Returns once the push was called.
 */
export async function stepForgetCut(env, check) {
  const store = await env.openStore({ create: false });
  const core = await loadCore(env.load("ship"));
  const friendKey = await FriendKey.load({ core, store, locks: env.locks });
  const owner = await loadOwner(env);
  let pushing;
  const pushed = new Promise((ok) => { pushing = ok; });
  const relay = { push: () => { pushing(); return new Promise(() => {}); }, removePeer: async () => {} };
  // Another holder of the keys, as a second tab would be.
  const other = await FriendKey.load({ core: await loadCore(env.load("ship")), store: await env.openStore({ create: false }), locks: env.locks });
  forgetBrowser({ friendKey, owner: { device_id: owner.id, enc_pk: owner.statement.enc_pk }, relay, waitMs: 60_000, wipe: env.wipe, mark: env.setMark, locks: env.locks });
  await pushed;
  check("cut: the mark is written before the tell", await env.marked());
  check("cut: the keys are still there while the tell waits", !friendKey.forgotten && (await store.get("identity")) !== undefined);
  check("cut: another holder of the keys refuses to seal", (await codeOfAsync(() => other.seal({ to: owner.id, recipient_enc_pk: owner.statement.enc_pk, type: "card.update", body: {}, ttl: 60 }))) === "key.forgotten" && other.forgotten);
}

/** Step "mark": only the mark is written (a page closed right after it). */
export async function stepMark(env, check) {
  let told = false;
  const holder = await FriendKey.load({ core: await loadCore(env.load("ship")), store: await env.openStore({ create: false }), locks: env.locks, onForgotten: () => { told = true; } });
  // Stores opened before the mark, as a tab that opened its store just before another tab's Forget would hold.
  const early = [await env.openStore({ create: false }), await env.openStore({ create: false })];
  const core = await loadCore(env.load("ship"));
  await env.setMark();
  check("mark: written", await env.marked());
  check("mark: no key is loaded from a store opened before it", (await codeOfAsync(() => FriendKey.load({ core, store: early[0], locks: env.locks }))) === "key.forget_pending");
  check("mark: nor made in one", (await codeOfAsync(() => FriendKey.create({ core, store: early[1], locks: env.locks }))) === "key.forget_pending");
  check("mark: a tab holding the keys refuses to open, and drops them", (await codeOfAsync(() => holder.open({ envelope: "{}", paired: [] }))) === "key.forgotten" && holder.forgotten && told);
  check("mark: nor changes the key", (await codeOfAsync(() => holder.maintain({ now: Date.now() + 40 * DAY }))) === "key.forgotten");
}

/**
 * Step "start": a page start with the mark set (after "forget-cut" or "mark"). The keys are still there; the store
 * will not open; finishForget wipes before anything else, and afterwards nothing is left.
 */
export async function stepStart(env, check, label) {
  check(`start (${label}): the mark is there`, await env.marked());
  if (env.dbNames) check(`start (${label}): the keys were left`, (await env.dbNames()).includes(DB_NAME));
  check(`start (${label}): the store will not open`, (await env.openStore({ create: false }).then(() => "ok", (e) => e.code)) === "store.forget_pending");
  check(`start (${label}): nor be made`, (await env.openStore({ create: true }).then(() => "ok", (e) => e.code)) === "store.forget_pending");
  const done = await finishForget({ marked: env.marked, wipe: env.wipe, locks: env.locks });
  check(`start (${label}): finishForget finishes the wipe`, done?.forgotten === true && done.left.length === 0, JSON.stringify(done));
  check(`start (${label}): the mark is gone`, !(await env.marked()));
  check(`start (${label}): no store`, (await env.openStore({ create: false })) === null);
  if (env.dbNames) check(`start (${label}): no database left`, (await env.dbNames()).length === 0, (await env.dbNames()).join());
  if (env.localCount) check(`start (${label}): localStorage is empty`, env.localCount() === 0);
  check(`start (${label}): a second start has nothing to finish`, (await finishForget({ marked: env.marked, wipe: env.wipe, locks: env.locks })) === null);
}
