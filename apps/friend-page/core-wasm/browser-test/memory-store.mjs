// For node-check.mjs only: a store in memory with the interface of src/key/store.mjs, a Web Lock stand-in and a
// wipe, so key-checks.js runs in Node, which has no IndexedDB. The browsers run the real ones.

export function memoryBrowser() {
  let db = null; // Map, or null when there is no database
  let mark = false; // the "forget pending" mark
  const open = new Set();

  class MemoryStore {
    #gone = false;
    #onGone = new Set();
    constructor() { open.add(this); }
    get gone() { return this.#gone; }
    async forgetPending() { return mark; }
    onGone(f) { this.#onGone.add(f); return () => this.#onGone.delete(f); }
    leave() {
      if (this.#gone) return;
      this.#gone = true;
      open.delete(this);
      for (const f of this.#onGone) f();
    }
    #check() { if (this.#gone || !db) throw Object.assign(new Error('store.gone'), { code: 'store.gone' }); }
    async get(k) { this.#check(); return db.get(k); }
    async getMany(ks) { this.#check(); return Object.fromEntries(ks.map((k) => [k, db.get(k)])); }
    async put(recs) {
      this.#check();
      for (const [k, v] of Object.entries(recs)) { if (v === undefined) db.delete(k); else db.set(k, v); }
    }
    close() { this.#gone = true; open.delete(this); }
  }

  const tails = new Map();
  const locks = {
    request(name, _opts, f) {
      const prev = tails.get(name) ?? Promise.resolve();
      const run = prev.then(() => f());
      tails.set(name, run.catch(() => {}));
      return run;
    },
  };

  return {
    locks,
    async openStore({ create = false } = {}) {
      if (mark) throw Object.assign(new Error('store.forget_pending'), { code: 'store.forget_pending' });
      if (!db) {
        if (!create) return null;
        db = new Map();
      }
      return new MemoryStore();
    },
    async wipe() {
      // As deleteDatabase does: every other connection is told to close first.
      for (const s of [...open]) s.leave();
      db = null;
      mark = false; // last, as wipe.mjs does
    },
    async setMark() { mark = true; },
    async marked() { return mark; },
  };
}
