// The wipe (C32): every IndexedDB database of the origin, localStorage, sessionStorage and the Cache Storage; every
// step runs even when another fails; the page's own databases go by name even when the browser's list fails; the
// "forget pending" mark goes last, and only when the IndexedDB step went; localStorage, sessionStorage or the Cache
// Storage failing is reported, and does not keep it. The real browsers run it too
// (core-wasm/browser-test/key-page.js).
import test from 'node:test';
import assert from 'node:assert/strict';
import { wipeBrowser, WipeError } from '../wipe.mjs';
import { DB_NAME, DB_NAMES, FORGET_DB } from '../settings.mjs';

function fakeIdb(names, { withList = true, listFails = false, failOn = null, hangOn = null } = {}) {
  const deleted = [];
  const idb = {
    deleteDatabase(name) {
      const req = {};
      queueMicrotask(() => {
        if (name === hangOn) { req.onblocked(); return; }
        if (name === failOn) { req.error = new Error('no'); req.onerror(); return; }
        deleted.push(name);
        req.onsuccess();
      });
      return req;
    },
  };
  if (withList) {
    idb.databases = async () => {
      if (listFails) throw new DOMException('the list is not available', 'UnknownError');
      return names.map((name) => ({ name, version: 1 }));
    };
  }
  return { idb, deleted };
}
const fakeStorage = () => ({ cleared: 0, clear() { this.cleared++; } });
function fakeCaches(keys) {
  const left = new Set(keys);
  return { left, async keys() { return [...left]; }, async delete(k) { left.delete(k); return true; } };
}

test('every database, both storages and every cache go; the mark last', async () => {
  const { idb, deleted } = fakeIdb([FORGET_DB, DB_NAME, 'cards', 'pieces']);
  const local = fakeStorage();
  const session = fakeStorage();
  const caches = fakeCaches(['a', 'b']);
  assert.deepEqual(await wipeBrowser({ idb, local, session, caches }), { left: [] });
  assert.equal(deleted.at(-1), FORGET_DB, 'the mark goes last');
  assert.deepEqual(deleted.sort(), [FORGET_DB, DB_NAME, 'cards', 'pieces'].sort());
  assert.equal(local.cleared, 1);
  assert.equal(session.cleared, 1);
  assert.equal(caches.left.size, 0);
});

test('a browser that cannot list its databases: the page\'s own still goes', async () => {
  const { idb, deleted } = fakeIdb([], { withList: false });
  await wipeBrowser({ idb, local: null, session: null, caches: null });
  assert.deepEqual(deleted, [DB_NAME, FORGET_DB]);
});

test('the browser\'s list of databases fails: every name the page uses still goes, and the wipe is complete', async () => {
  const { idb, deleted } = fakeIdb([DB_NAME, 'cards'], { listFails: true });
  const local = fakeStorage();
  await wipeBrowser({ idb, local, session: null, caches: null });
  assert.ok(DB_NAMES.includes(DB_NAME));
  assert.deepEqual(deleted, [...DB_NAMES, FORGET_DB]);
  assert.equal(local.cleared, 1);
});

test('localStorage always throws: reported, and the mark still goes', async () => {
  const { idb, deleted } = fakeIdb([DB_NAME, FORGET_DB]);
  const local = { clear() { throw new DOMException('blocked', 'SecurityError'); } };
  const caches = fakeCaches(['a']);
  assert.deepEqual(await wipeBrowser({ idb, local, session: null, caches }), { left: ['localstorage'] });
  assert.deepEqual(deleted, [DB_NAME, FORGET_DB]);
  assert.equal(caches.left.size, 0);
});

test('Cache Storage always fails (its list or a delete): reported, and the mark still goes', async () => {
  for (const caches of [
    { async keys() { throw new DOMException('no', 'SecurityError'); } },
    { async keys() { return ['a']; }, async delete() { throw new DOMException('no', 'UnknownError'); } },
  ]) {
    const { idb, deleted } = fakeIdb([DB_NAME, 'cards', FORGET_DB]);
    const local = fakeStorage();
    assert.deepEqual(await wipeBrowser({ idb, local, session: null, caches }), { left: ['caches'] });
    assert.deepEqual(deleted.sort(), [DB_NAME, 'cards', FORGET_DB].sort());
    assert.equal(local.cleared, 1);
  }
});

test('one step fails: the others still run, and the failure is reported', async () => {
  const { idb, deleted } = fakeIdb([DB_NAME, 'cards'], { failOn: 'cards' });
  const local = { clear() { throw new Error('blocked'); } };
  const session = fakeStorage();
  const caches = fakeCaches(['a']);
  await assert.rejects(wipeBrowser({ idb, local, session, caches }), (e) => {
    assert.ok(e instanceof WipeError);
    assert.equal(e.code, 'wipe.incomplete');
    assert.deepEqual(e.failed, ['localstorage', 'indexeddb']);
    return true;
  });
  assert.deepEqual(deleted, [DB_NAME], 'the mark stays, so the next page start wipes again');
  assert.equal(session.cleared, 1);
  assert.equal(caches.left.size, 0);
});

test('a database another tab will not let go of: the wipe ends, reports it, and the rest is gone', async () => {
  const { idb, deleted } = fakeIdb([DB_NAME, 'cards'], { hangOn: 'cards' });
  const local = fakeStorage();
  const t0 = Date.now();
  await assert.rejects(wipeBrowser({ idb, local, session: null, caches: null, waitMs: 30 }), (e) => {
    assert.deepEqual(e.failed, ['indexeddb']);
    return true;
  });
  assert.ok(Date.now() - t0 < 1000);
  assert.deepEqual(deleted, [DB_NAME], 'the mark stays');
  assert.equal(local.cleared, 1);
});

test('the mark itself cannot be deleted: reported (the next page start wipes again, which is harmless)', async () => {
  const { idb, deleted } = fakeIdb([DB_NAME, FORGET_DB], { failOn: FORGET_DB });
  await assert.rejects(wipeBrowser({ idb, local: null, session: null, caches: null }), (e) => {
    assert.deepEqual(e.failed, ['mark']);
    return true;
  });
  assert.deepEqual(deleted, [DB_NAME]);
});
