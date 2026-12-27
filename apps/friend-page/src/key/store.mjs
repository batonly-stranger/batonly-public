// What the friend's page keeps, in the page origin's IndexedDB (C32, #1433; design note N8 and N9). One database,
// one object store; every write of several records is one transaction, asked to be durable before it completes.
//
// The store is never made by accident: only `openStore({ create: true })` (when the friend first gets keys) may make
// the database. Any other open of a database that is not there stops its own upgrade, so the browser does not make
// an empty one. That matters after "Forget this browser": a second tab of the page that still runs cannot bring the
// database back.
//
// When another tab deletes the database (Forget), this tab's connection is asked to close ("versionchange"): it
// closes at once and calls `onGone`. A connection the browser ends by itself is opened again; only if the database
// is no longer there does that count as gone.
//
// The "forget pending" mark lives here too, in a database of its own (FORGET_DB): Forget writes it before anything
// else, the wipe deletes it last, and `openStore` refuses while it is there, so no tab opens the keys of a Forget
// that has not finished.

import { DB_NAME, DB_VERSION, FORGET_DB, FORGET_STORE, STORE } from './settings.mjs';

export class StoreError extends Error {
  constructor(code, detail) {
    super(`${code}: ${detail}`);
    this.name = 'StoreError';
    this.code = code;
  }
}

const done = (req) => new Promise((ok, fail) => {
  req.onsuccess = () => ok(req.result);
  req.onerror = () => fail(req.error);
});

const finished = (tx) => new Promise((ok, fail) => {
  tx.oncomplete = () => ok();
  tx.onerror = () => fail(tx.error);
  tx.onabort = () => fail(tx.error || new StoreError('store.aborted', 'the write was stopped'));
});

// Open a database; null when there is none and `create` is false (the empty one is not kept).
function openDb(idb, create, name = DB_NAME, store = STORE) {
  return new Promise((ok, fail) => {
    let refused = false;
    const req = idb.open(name, DB_VERSION);
    req.onupgradeneeded = (e) => {
      if (e.oldVersion === 0 && !create) {
        // A new, empty database would be made: stop, so the browser deletes it again.
        refused = true;
        req.transaction.abort();
        return;
      }
      if (!req.result.objectStoreNames.contains(store)) req.result.createObjectStore(store);
    };
    req.onsuccess = () => ok(req.result);
    req.onerror = (e) => {
      if (refused) {
        e.preventDefault();
        ok(null);
      } else {
        fail(req.error);
      }
    };
    // Another tab is still on an older version: nothing to do but wait (there is only version 1).
    req.onblocked = () => {};
  });
}

/**
 * Open the page's store. Resolves to a Store, or to null when there is none and `create` is false.
 * @param {{ idb?: IDBFactory, create?: boolean }} [options]
 */
export async function openStore({ idb = globalThis.indexedDB, create = false } = {}) {
  if (!idb) throw new StoreError('store.unsupported', 'this browser has no IndexedDB');
  if (await forgetMarked(idb)) {
    throw new StoreError('store.forget_pending', 'a Forget of this browser has not finished: finishForget() first');
  }
  const db = await openDb(idb, create);
  return db ? new Store(idb, db) : null;
}

/**
 * Write the "forget pending" mark, and resolve only once it is on disk (`durability: "strict"`). Throws when it
 * cannot be written (forget.mjs then wipes at once, without telling the owner first).
 */
export async function setForgetMark(idb = globalThis.indexedDB, now = Date.now()) {
  if (!idb) throw new StoreError('store.unsupported', 'this browser has no IndexedDB');
  const db = await openDb(idb, true, FORGET_DB, FORGET_STORE);
  db.onversionchange = () => db.close(); // the wipe deletes it: let go at once
  try {
    const tx = db.transaction(FORGET_STORE, 'readwrite', { durability: 'strict' });
    const end = finished(tx);
    tx.objectStore(FORGET_STORE).put({ since: now }, 'pending');
    await end;
  } finally {
    db.close();
  }
}

/**
 * Whether the "forget pending" mark is there. Opens nothing else, and makes no database. A browser without
 * IndexedDB keeps nothing, so it has no mark either.
 */
export async function forgetMarked(idb = globalThis.indexedDB) {
  if (!idb) return false;
  const db = await openDb(idb, false, FORGET_DB, FORGET_STORE);
  if (!db) return false;
  db.close();
  return true;
}

export class Store {
  #idb;
  #db;
  #ready = Promise.resolve();
  #gone = false;
  #onGone = new Set();

  constructor(idb, db) {
    this.#idb = idb;
    this.#attach(db);
  }

  #attach(db) {
    this.#db = db;
    // Another tab deletes the database (Forget): let go at once, and say so.
    db.onversionchange = () => this.#leave();
    // The browser ended the connection by itself. That does not by itself mean the data is gone (it can happen
    // while it is all still there), so open it again; only a database that is no longer there counts as gone.
    db.onclose = () => {
      if (this.#gone) return;
      this.#ready = openDb(this.#idb, false).then(
        (again) => (again ? this.#attach(again) : this.#leave()),
        () => this.#leave(),
      );
    };
  }

  #leave() {
    if (this.#gone) return;
    this.#gone = true;
    try { this.#db.close(); } catch { /* already closed */ }
    for (const f of this.#onGone) {
      try { f(); } catch { /* a listener's fault is its own */ }
    }
  }

  get gone() { return this.#gone; }

  /** Whether the "forget pending" mark is there (friend-key.mjs checks it before every call under the key lock). */
  forgetPending() { return forgetMarked(this.#idb); }

  /** Call `f` once when the store is deleted under this tab. Returns a function that removes it. */
  onGone(f) {
    this.#onGone.add(f);
    return () => this.#onGone.delete(f);
  }

  async #tx(mode) {
    await this.#ready;
    if (this.#gone) throw new StoreError('store.gone', 'the page\'s data was removed from this browser');
    // `durability: "strict"`: the write is on disk before `complete` (browsers that do not know it ignore it).
    return this.#db.transaction(STORE, mode, { durability: 'strict' });
  }

  /** One record, or undefined. */
  async get(name) {
    return done((await this.#tx('readonly')).objectStore(STORE).get(name));
  }

  /** Several records at once: {name: value}. */
  async getMany(names) {
    const os = (await this.#tx('readonly')).objectStore(STORE);
    const values = await Promise.all(names.map((n) => done(os.get(n))));
    return Object.fromEntries(names.map((n, i) => [n, values[i]]));
  }

  /** Write records in one transaction: {name: value}; a value of undefined deletes that record. All or none. */
  async put(records) {
    const tx = await this.#tx('readwrite');
    const os = tx.objectStore(STORE);
    const end = finished(tx);
    try {
      for (const [name, value] of Object.entries(records)) {
        if (value === undefined) os.delete(name);
        else os.put(value, name);
      }
    } catch (e) {
      // A value the browser cannot keep throws here: none of this call's records is written.
      try { tx.abort(); } catch { /* already ended */ }
      end.catch(() => {});
      throw e;
    }
    return end;
  }

  /** Close this tab's connection (Forget does, before it deletes the database). */
  close() {
    if (this.#gone) return;
    this.#gone = true;
    this.#db.close();
  }
}
