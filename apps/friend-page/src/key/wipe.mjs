// "Forget this browser", the wipe (C32, #1433; N9: it wipes every store of the origin). Everything the page's origin
// keeps in this browser goes: localStorage, sessionStorage, the Cache Storage, and every IndexedDB database (the
// keys, the receiver state, the cards and pieces, whoever wrote them). The page never reads or sets a cookie (N7),
// its content policy forbids a service worker (`worker-src 'none'`), and no page code uses the origin's private file
// system (`navigator.storage.getDirectory`). That last one is not touched on purpose: in the browser test, WebKit
// lost what the page wrote after a wipe that opened it.
//
// Every step runs even when one before it failed. A database another tab holds open and does not let go of within
// WIPE_DB_WAIT_MS counts as failed (its delete still goes on, and finishes when that tab lets go), so the wipe never
// waits for ever.
//
// The databases: every name the page itself uses (DB_NAMES) is deleted by name, always. The browser's list
// (`indexedDB.databases()`) only adds names; a browser without it, or a list that fails, still loses every known one.
//
// What counts: the keys and the cards live only in IndexedDB, so the IndexedDB step is the wipe. When it went
// through, the "forget pending" mark (FORGET_DB, store.mjs) is deleted last, and the wipe resolves; a localStorage,
// sessionStorage or Cache Storage that could not be cleared is only reported (`left`), and never keeps the mark: a
// browser where one of those fails every time would otherwise run the wipe again at every page start, for ever. When
// the IndexedDB step failed, or did not run to the end (a closed tab, a crash), the mark stays, the wipe throws
// WipeError, and the next page start runs it again (forget.mjs, finishForget).

import { DB_NAMES, FORGET_DB, WIPE_DB_WAIT_MS } from './settings.mjs';

export class WipeError extends Error {
  constructor(failed) {
    super(`wipe.incomplete: ${failed.join(', ')}`);
    this.name = 'WipeError';
    this.code = 'wipe.incomplete';
    this.failed = failed;
  }
}

function deleteDatabase(idb, name, waitMs) {
  return new Promise((ok, fail) => {
    const timer = setTimeout(() => fail(new Error('blocked')), waitMs);
    const req = idb.deleteDatabase(name);
    req.onsuccess = () => { clearTimeout(timer); ok(); };
    req.onerror = () => { clearTimeout(timer); fail(req.error); };
    // "blocked": a tab of the page still holds it open. The key store closes on "versionchange" (store.mjs), after
    // which the delete goes on by itself; the timer covers a connection that does not.
    req.onblocked = () => {};
  });
}

/**
 * @param {{ idb?: IDBFactory|null, local?: Storage|null, session?: Storage|null, caches?: CacheStorage|null,
 *           waitMs?: number }} [where]
 *   The browser's own by default; tests pass their own.
 * @returns {Promise<{left: string[]}>} the stores besides IndexedDB that could not be cleared ('localstorage',
 *   'sessionstorage', 'caches'); empty when everything went. Throws WipeError when the IndexedDB step or the mark's
 *   delete failed: then the mark stays.
 */
export async function wipeBrowser({
  idb = globalThis.indexedDB,
  local = safe(() => globalThis.localStorage),
  session = safe(() => globalThis.sessionStorage),
  caches = globalThis.caches,
  waitMs = WIPE_DB_WAIT_MS,
} = {}) {
  const left = []; // reported, not fatal
  const failed = []; // the keys or the cards may still be there: the mark stays
  const step = async (into, name, f) => {
    try { await f(); } catch { into.push(name); }
  };

  await step(left, 'localstorage', () => { if (local) local.clear(); });
  await step(left, 'sessionstorage', () => { if (session) session.clear(); });
  await step(left, 'caches', async () => {
    if (!caches) return;
    for (const k of await caches.keys()) await caches.delete(k);
  });
  await step(failed, 'indexeddb', async () => {
    if (!idb) return;
    const names = new Set(DB_NAMES);
    try {
      if (typeof idb.databases === 'function') {
        for (const d of await idb.databases()) if (d && typeof d.name === 'string') names.add(d.name);
      }
    } catch {
      // The list failed: the known names above still go.
    }
    names.delete(FORGET_DB); // last, below
    const results = await Promise.allSettled([...names].map((n) => deleteDatabase(idb, n, waitMs)));
    if (results.some((r) => r.status === 'rejected')) throw new Error('a database stayed');
  });
  if (!failed.length) {
    await step(failed, 'mark', () => (idb ? deleteDatabase(idb, FORGET_DB, waitMs) : undefined));
  }

  if (failed.length) throw new WipeError([...left, ...failed]);
  return { left };
}

// localStorage throws (rather than being absent) where the browser blocks storage.
function safe(f) {
  try { return f(); } catch { return null; }
}
