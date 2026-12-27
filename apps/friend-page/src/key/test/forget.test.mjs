// "Forget this browser", the flow (C32): mark first, tell the owner once, for at most the wait, then wipe whatever
// happened (Bob, 14 Dec: one try, 10 s, then wipe anyway; the wipe runs when the push throws or runs out of time; no
// retry). A Forget cut short is finished by the next page start (finishForget).
import test from 'node:test';
import assert from 'node:assert/strict';
import { finishForget, forgetBrowser as forgetBrowserWith } from '../forget.mjs';
import { DB_NAME, FORGET_DB, FORGET_LOCK, LEAVE_WAIT_MS, LOCK_NAME } from '../settings.mjs';
import { wipeBrowser } from '../wipe.mjs';

// Every call here writes its mark to `log` (the real one is store.mjs's setForgetMark, run in the browser test),
// and takes no real Web Lock unless the test passes `locks`.
const noLocks = { request: async (_n, _o, f) => f() };
let markLog = null;
const forgetBrowser = (args) => forgetBrowserWith({
  mark: async () => { markLog?.push('mark'); },
  locks: noLocks,
  ...args,
});

const owner = { device_id: 'owner-id', enc_pk: 'owner-pk' };

function fakeKey(log) {
  return {
    forgotten: false,
    async sealLeaving({ owner: o }) { log.push(`seal:${o.device_id}`); return 'ENVELOPE'; },
    async forget(wipe) { log.push('drop-keys'); this.forgotten = true; return wipe(); },
  };
}

const fakeLocks = (log) => ({ request: async (name, opts, f) => { log.push(`lock:${name}`); return f(); } });

test('the wait is 10 seconds', () => assert.equal(LEAVE_WAIT_MS, 10_000));

test('relay takes it: the mark, then pair.remove pushed, then peers.remove, then the wipe', async () => {
  const log = [];
  markLog = log;
  const relay = {
    async push(env, { signal }) { assert.ok(signal); log.push(`push:${env}`); },
    async removePeer(id) { log.push(`remove-peer:${id}`); },
  };
  const out = await forgetBrowser({ friendKey: fakeKey(log), owner, relay, wipe: async () => { log.push('wipe'); } });
  markLog = null;
  assert.deepEqual(out, { told: true, marked: true, left: [] });
  assert.deepEqual(log, ['mark', 'seal:owner-id', 'push:ENVELOPE', 'remove-peer:owner-id', 'drop-keys', 'wipe']);
});

test('the push fails: no retry, and the wipe runs', async () => {
  const log = [];
  let pushes = 0;
  const relay = {
    async push() { pushes++; throw new Error('relay.unreachable'); },
    async removePeer() { log.push('remove-peer'); },
  };
  const out = await forgetBrowser({ friendKey: fakeKey(log), owner, relay, wipe: async () => { log.push('wipe'); } });
  assert.deepEqual(out, { told: false, marked: true, left: [] });
  assert.equal(pushes, 1);
  assert.deepEqual(log, ['seal:owner-id', 'drop-keys', 'wipe']);
});

test('the push runs out of time: it is stopped, no retry, and the wipe runs', async () => {
  const log = [];
  let pushes = 0;
  let signalSeen;
  const relay = {
    push(_env, { signal }) { pushes++; signalSeen = signal; return new Promise(() => {}); },
    async removePeer() { log.push('remove-peer'); },
  };
  const t0 = Date.now();
  const out = await forgetBrowser({ friendKey: fakeKey(log), owner, relay, waitMs: 30, wipe: async () => { log.push('wipe'); } });
  assert.ok(Date.now() - t0 >= 25);
  assert.deepEqual(out, { told: false, marked: true, left: [] });
  assert.equal(signalSeen.aborted, true, 'the push is told to stop');
  assert.deepEqual(log, ['seal:owner-id', 'drop-keys', 'wipe']);
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(pushes, 1, 'nothing runs after the wipe');
  assert.deepEqual(log, ['seal:owner-id', 'drop-keys', 'wipe']);
});

test('peers.remove fails after the push: not told, and the wipe runs', async () => {
  const log = [];
  const relay = { async push() {}, async removePeer() { throw new Error('relay.closed'); } };
  const out = await forgetBrowser({ friendKey: fakeKey(log), owner, relay, wipe: async () => { log.push('wipe'); } });
  assert.deepEqual(out, { told: false, marked: true, left: [] });
  assert.deepEqual(log.slice(-2), ['drop-keys', 'wipe']);
});

test('sealing fails (a stopped core): the wipe runs', async () => {
  const log = [];
  const fk = fakeKey(log);
  fk.sealLeaving = async () => { throw new Error('core.stopped'); };
  const out = await forgetBrowser({ friendKey: fk, owner, relay: { push: async () => {}, removePeer: async () => {} }, wipe: async () => { log.push('wipe'); } });
  assert.deepEqual(out, { told: false, marked: true, left: [] });
  assert.deepEqual(log, ['drop-keys', 'wipe']);
});

test('no owner yet, or no relay: nothing to tell, the wipe runs', async () => {
  for (const args of [{ owner: null, relay: { push: async () => assert.fail(), removePeer: async () => assert.fail() } }, { owner, relay: null }]) {
    const log = [];
    const out = await forgetBrowser({ friendKey: fakeKey(log), ...args, wipe: async () => { log.push('wipe'); } });
    assert.deepEqual(out, { told: false, marked: true, left: [] });
    assert.deepEqual(log, ['drop-keys', 'wipe']);
  }
});

test('keys already lost: the wipe runs under the Forget lock and the key lock', async () => {
  const log = [];
  const out = await forgetBrowser({ friendKey: null, owner, relay: null, locks: fakeLocks(log), wipe: async () => { log.push('wipe'); } });
  assert.deepEqual(out, { told: false, marked: true, left: [] });
  assert.deepEqual(log, [`lock:${FORGET_LOCK}`, `lock:${LOCK_NAME}`, 'wipe']);
});

test('the whole Forget runs under the Forget lock, the mark first', async () => {
  const log = [];
  markLog = log;
  const relay = { async push() { log.push('push'); }, async removePeer() { log.push('remove-peer'); } };
  await forgetBrowser({ friendKey: fakeKey(log), owner, relay, locks: fakeLocks(log), wipe: async () => { log.push('wipe'); } });
  markLog = null;
  assert.deepEqual(log, [`lock:${FORGET_LOCK}`, 'mark', 'seal:owner-id', 'push', 'remove-peer', 'drop-keys', 'wipe']);
});

test('the mark cannot be written: no tell, the wipe runs at once', async () => {
  const log = [];
  const relay = { async push() { log.push('push'); }, async removePeer() { log.push('remove-peer'); } };
  const out = await forgetBrowser({
    friendKey: fakeKey(log), owner, relay, mark: async () => { throw new Error('QuotaExceededError'); },
    wipe: async () => { log.push('wipe'); },
  });
  assert.deepEqual(out, { told: false, marked: false, left: [] });
  assert.deepEqual(log, ['drop-keys', 'wipe']);
});

// A browser in memory for the next tests: what is kept, and the mark. The wipe takes both away, the mark last.
function fakeBrowser() {
  const b = {
    keys: true,
    mark: false,
    wipes: 0,
    setMark: async () => { b.mark = true; },
    marked: async () => b.mark,
    wipe: async () => { b.wipes++; b.keys = false; b.mark = false; },
  };
  return b;
}

test('the tab is closed during the tell: the mark and the keys are left, and the next page start wipes first', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] }); // the 10 s never run out: the tab is gone before
  const b = fakeBrowser();
  const fk = { forgotten: false, async sealLeaving() { return 'ENVELOPE'; }, async forget(wipe) { await wipe(); } };
  let pushing;
  const pushed = new Promise((ok) => { pushing = ok; });
  const relay = { push() { pushing(); return new Promise(() => {}); }, async removePeer() {} };
  // Not awaited: the tab closes while the push waits.
  forgetBrowser({ friendKey: fk, owner, relay, mark: b.setMark, wipe: b.wipe });
  await pushed;
  assert.equal(b.mark, true, 'the mark is written before the tell');
  assert.equal(b.keys, true, 'the keys are still there while the tell runs');
  assert.equal(b.wipes, 0);

  // The page starts again: the wipe runs before anything else, under both locks, with nothing sent.
  const log = [];
  const done = await finishForget({ marked: b.marked, wipe: async () => { log.push('wipe'); await b.wipe(); }, locks: fakeLocks(log) });
  assert.deepEqual(done, { forgotten: true, left: [] }, 'the page shows the last sentence');
  assert.deepEqual(log, [`lock:${FORGET_LOCK}`, `lock:${LOCK_NAME}`, 'wipe']);
  assert.equal(b.keys, false);
  assert.equal(b.mark, false);
});

test('a page start with the mark set wipes; without it nothing runs', async () => {
  const b = fakeBrowser();
  assert.equal(await finishForget({ marked: b.marked, wipe: b.wipe, locks: noLocks }), null);
  assert.equal(b.wipes, 0);
  await b.setMark();
  assert.deepEqual(await finishForget({ marked: b.marked, wipe: b.wipe, locks: noLocks }), { forgotten: true, left: [] });
  assert.equal(b.wipes, 1);
  assert.equal(b.keys, false);
  assert.equal(await finishForget({ marked: b.marked, wipe: b.wipe, locks: noLocks }), null, 'done once');
});

test('a page start that waited for a running Forget does not wipe again once its mark is gone', async () => {
  let asks = 0;
  const log = [];
  const done = await finishForget({ marked: async () => ++asks === 1, wipe: async () => { log.push('wipe'); }, locks: noLocks });
  assert.deepEqual(done, { forgotten: true, left: [] }, 'the Forget it waited for is done');
  assert.equal(asks, 2, 'asked again under the locks');
  assert.deepEqual(log, [], 'new keys made meanwhile are not taken');
});

test('a page start whose IndexedDB step fails: not forgotten, the failure named, and nothing thrown', async () => {
  const wipe = async () => { throw Object.assign(new Error('wipe.incomplete'), { failed: ['caches', 'indexeddb'] }); };
  assert.deepEqual(await finishForget({ marked: async () => true, wipe, locks: noLocks }),
    { forgotten: false, failed: ['caches', 'indexeddb'] });
});

test('a page start that cannot read the mark: not forgotten, and nothing thrown', async () => {
  const marked = async () => { throw new DOMException('no', 'UnknownError'); };
  assert.deepEqual(await finishForget({ marked, wipe: async () => {}, locks: noLocks }), { forgotten: false, failed: ['mark'] });
});

// The real wipe, with an IndexedDB in memory that holds the keys and the mark, and other stores that always fail.
function failingStoresBrowser() {
  const dbs = new Set([DB_NAME, FORGET_DB]);
  const idb = {
    databases: async () => [...dbs].map((name) => ({ name, version: 1 })),
    deleteDatabase(name) {
      const req = {};
      queueMicrotask(() => { dbs.delete(name); req.onsuccess(); });
      return req;
    },
  };
  const always = () => { throw new DOMException('the storage is blocked', 'SecurityError'); };
  return {
    dbs,
    marked: async () => dbs.has(FORGET_DB),
    wipe: () => wipeBrowser({ idb, local: { clear: always }, session: { clear: always }, caches: { keys: async () => always() } }),
  };
}

test('localStorage, sessionStorage and Cache Storage fail every time: the keys go, the mark goes, and the next start works', async () => {
  const b = failingStoresBrowser();
  const first = await finishForget({ marked: b.marked, wipe: b.wipe, locks: noLocks });
  assert.deepEqual(first, { forgotten: true, left: ['localstorage', 'sessionstorage', 'caches'] });
  assert.equal(b.dbs.has(DB_NAME), false, 'the keys are gone');
  assert.equal(b.dbs.has(FORGET_DB), false, 'the mark is gone');
  assert.equal(await finishForget({ marked: b.marked, wipe: b.wipe, locks: noLocks }), null, 'the next start goes on as usual');
});

test('a Forget whose other stores fail every time: the wipe went, and Forget says what was left', async () => {
  const b = failingStoresBrowser();
  const log = [];
  const out = await forgetBrowser({ friendKey: fakeKey(log), owner: null, relay: null, wipe: b.wipe });
  assert.deepEqual(out, { told: false, marked: true, left: ['localstorage', 'sessionstorage', 'caches'] });
  assert.equal(b.dbs.size, 0, 'no database and no mark left');
});

test('a wipe that fails is reported (the view keeps the question)', async () => {
  const log = [];
  await assert.rejects(
    forgetBrowser({ friendKey: fakeKey(log), owner: null, relay: null, wipe: async () => { throw new Error('wipe.incomplete'); } }),
    /wipe.incomplete/,
  );
});

test('the seal waits past the time (another tab holds the lock): nothing is pushed afterwards', async () => {
  const log = [];
  const fk = fakeKey(log);
  let release;
  fk.sealLeaving = () => new Promise((ok) => { release = () => ok('LATE'); });
  const relay = { async push() { log.push('push'); }, async removePeer() { log.push('remove-peer'); } };
  const out = await forgetBrowser({ friendKey: fk, owner, relay, waitMs: 20, wipe: async () => { log.push('wipe'); } });
  assert.deepEqual(out, { told: false, marked: true, left: [] });
  release();
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(log, ['drop-keys', 'wipe']);
});

test('the push runs out of time after it answered late: peers.remove is not called after the wipe', async () => {
  const log = [];
  let answer;
  const relay = {
    push() { return new Promise((ok) => { answer = ok; }); },
    async removePeer() { log.push('remove-peer'); },
  };
  await forgetBrowser({ friendKey: fakeKey(log), owner, relay, waitMs: 20, wipe: async () => { log.push('wipe'); } });
  answer();
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(log, ['seal:owner-id', 'drop-keys', 'wipe']);
});
