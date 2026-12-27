// The friend's keys in the browser (C32, #1433; design note N8). Batonly has no accounts: these keys are the friend.
//
// - The device key (Ed25519) is a WebCrypto key made with `extractable: false` and kept as a CryptoKey in the
//   page origin's IndexedDB (store.mjs). The page can sign with it and cannot copy it. It never enters the core.
// - The encryption key (X25519) is made and used inside the WebAssembly core; it leaves the core only as `stored`,
//   the key ring, which is kept in the same store and given back with `ring_load`.
// - It changes every 30 days, as on other devices: `maintain` runs when the page opens. When the core says
//   `rotation_due`, it makes a new key (the core keeps the old one 14 days), stores the ring together with the new
//   statement waiting to be sent, and then sends it to the owner as `identity.update` (7 days). Old keys past their
//   14 days are pruned. Like other devices, the page changes its key only while it runs.
// - Opening: one `open` at a time across the page's tabs (one Web Lock), with the newest receiver state read from
//   the store, and the returned state stored before `open` resolves, so the caller acts only on a committed payload.
//   Sealing takes the same lock, and stores the next `seq` before it seals.
// - Every tab re-reads the ring under the lock before it uses it, so a key another tab changed is used here too.
// - Every call under the lock first checks the "forget pending" mark (store.mjs): a tab that holds the keys while
//   another tab's Forget runs, or was cut short, drops them and refuses (`key.forgotten`), so it neither opens, seals
//   nor changes the key. Only the Forget's own `pair.remove` (sealLeaving) is sealed after the mark. `create` and
//   `load` check it under the same lock too, so no key is made or loaded while a Forget is pending
//   (`key.forget_pending`), even with a store opened before the mark.
// - The mark itself is written under the Forget lock only, not the key lock: a call that found no mark just before it
//   was written finishes first (it began before the Forget), and the Forget's seal and wipe wait for the key lock.
//
// No path exports the device key, and nothing here writes key material anywhere but the store.

import { CoreError, toB64u } from '../lib/core/core.js';
import { KEY_UPDATE_TTL_S, LEAVE_TTL_S, LOCK_NAME, RECORD, RESEAL_AFTER_MS } from './settings.mjs';

export class KeyError extends Error {
  constructor(code, detail) {
    super(`${code}: ${detail}`);
    this.name = 'KeyError';
    this.code = code;
  }
}

function lockOf(locks) {
  const l = locks ?? globalThis.navigator?.locks;
  if (!l || typeof l.request !== 'function') {
    throw new KeyError('key.unsupported', 'this browser has no Web Locks');
  }
  return l;
}

function usableDeviceKey(key) {
  return typeof CryptoKey !== 'undefined' && key instanceof CryptoKey && key.type === 'private'
    && key.algorithm?.name === 'Ed25519' && key.extractable === false && key.usages.includes('sign');
}

// Under the key lock, in `create` and `load`: a Forget is pending (its mark is there, or cannot be read), so close the
// store and refuse.
async function refuseIfForgetting(store) {
  let pending;
  try {
    pending = await store.forgetPending();
  } catch {
    pending = true; // the mark cannot be read: as if it were there
  }
  if (pending) {
    store.close();
    throw new KeyError('key.forget_pending', 'a Forget of this browser has not finished: finishForget() first');
  }
}

export class FriendKey {
  #core;
  #store;
  #locks;
  #deviceId;
  #key;
  #loadedStored = null;
  #gone = false;
  #onForgotten;

  constructor({ core, store, locks, deviceId, key, stored, onForgotten }) {
    this.#core = core;
    this.#store = store;
    this.#locks = locks;
    this.#deviceId = deviceId;
    this.#key = key;
    this.#loadedStored = stored;
    this.#onForgotten = onForgotten;
    store.onGone(() => this.#drop());
  }

  /**
   * Make the friend's keys, the first time (when the friend opens a link with no keys in this browser). Refuses if
   * this browser already has them (`key.exists`), or while a Forget is pending (`key.forget_pending`). Returns the
   * FriendKey and the first encryption key statement, for the pairing.
   * @param {{ core, store, locks?, now?: number, onForgotten?: () => void }} args `store` from openStore({create: true})
   */
  static async create({ core, store, locks, now = Date.now(), onForgotten }) {
    const l = lockOf(locks);
    let pair;
    try {
      pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
    } catch {
      throw new KeyError('key.unsupported', 'this browser cannot make an Ed25519 key');
    }
    if (pair.privateKey.extractable !== false) throw new KeyError('key.unsupported', 'the key could be copied');
    const deviceId = toB64u(await crypto.subtle.exportKey('raw', pair.publicKey));
    return l.request(LOCK_NAME, { mode: 'exclusive' }, async () => {
      await refuseIfForgetting(store);
      if (await store.get(RECORD.identity)) throw new KeyError('key.exists', 'this browser already has keys');
      core.call('ring_forget');
      const { statement, stored } = await core.newKeyWith(pair.privateKey, { device_id: deviceId, now });
      try {
        await store.put({
          [RECORD.identity]: { device_id: deviceId, key: pair.privateKey },
          [RECORD.ring]: { stored },
          [RECORD.receiver]: { state: null },
          [RECORD.sendSeq]: {},
        });
      } catch (e) {
        core.call('ring_forget');
        throw e;
      }
      const fk = new FriendKey({ core, store, locks: l, deviceId, key: pair.privateKey, stored, onForgotten });
      return { friendKey: fk, statement };
    });
  }

  /**
   * The keys this browser kept. Null when it has none (a new device: the only way in is a link, N9). Throws
   * KeyError "key.lost" when what is kept cannot be used (part of it is gone, or the key came back unusable): to the
   * friend that is the same as none, but the caller wipes the rest first (wipe.mjs). Throws "key.forget_pending"
   * while a Forget is pending (finishForget first).
   * @param {{ core, store, locks?, onForgotten?: () => void }} args `store` from openStore(); null means none.
   */
  static async load({ core, store, locks, onForgotten }) {
    if (!store) return null;
    const l = lockOf(locks);
    return l.request(LOCK_NAME, { mode: 'exclusive' }, async () => {
      await refuseIfForgetting(store);
      const { [RECORD.identity]: id, [RECORD.ring]: ring } = await store.getMany([RECORD.identity, RECORD.ring]);
      if (!id && !ring) return null;
      if (!id || !ring || typeof id.device_id !== 'string' || typeof ring.stored !== 'string' || !usableDeviceKey(id.key)) {
        throw new KeyError('key.lost', 'the keys this browser kept cannot be used');
      }
      try {
        core.call('ring_load', { device_id: id.device_id, stored: ring.stored });
      } catch (e) {
        if (e instanceof CoreError && e.code !== 'core.stopped') throw new KeyError('key.lost', `the key ring does not load (${e.code})`);
        throw e;
      }
      return new FriendKey({ core, store, locks: l, deviceId: id.device_id, key: id.key, stored: ring.stored, onForgotten });
    });
  }

  get deviceId() { return this.#deviceId; }

  /** True once the page's data was removed (Forget, here or in another tab). Every call then throws "key.forgotten". */
  get forgotten() { return this.#gone; }

  // `notify`: tell the page (another tab forgot, or the browser removed the data); not for this tab's own Forget.
  #drop(notify = true) {
    if (this.#gone) return;
    this.#gone = true;
    this.#key = null;
    try { this.#core.call('ring_forget'); } catch { /* a stopped core holds nothing */ }
    if (notify) {
      try { this.#onForgotten?.(); } catch { /* the listener's own fault */ }
    }
  }

  // `leaving`: the Forget's own pair.remove, the one call allowed after the mark.
  #locked(f, { leaving = false } = {}) {
    if (this.#gone) return Promise.reject(new KeyError('key.forgotten', 'this browser forgot its keys'));
    return this.#locks.request(LOCK_NAME, { mode: 'exclusive' }, async () => {
      if (this.#gone) throw new KeyError('key.forgotten', 'this browser forgot its keys');
      if (!leaving && (await this.#store.forgetPending())) {
        this.#drop();
        this.#store.close();
        throw new KeyError('key.forgotten', 'this browser is forgetting its keys');
      }
      await this.#syncRing();
      return f();
    });
  }

  // Under the lock: the ring as stored (another tab may have changed it).
  async #syncRing() {
    const ring = await this.#store.get(RECORD.ring);
    if (!ring || typeof ring.stored !== 'string') throw new KeyError('key.lost', 'the key ring is gone');
    if (ring.stored === this.#loadedStored) return;
    this.#core.call('ring_load', { device_id: this.#deviceId, stored: ring.stored });
    this.#loadedStored = ring.stored;
  }

  // Under the lock: store the core's ring; if that fails, the next call loads the stored ring again.
  async #storeRing(stored, more = {}) {
    try {
      await this.#store.put({ [RECORD.ring]: { stored }, ...more });
      this.#loadedStored = stored;
    } catch (e) {
      this.#loadedStored = null;
      throw e;
    }
  }

  /** The current encryption key statement. */
  async statement({ now = Date.now() } = {}) {
    return this.#locked(async () => this.#core.call('ring_status', { device_id: this.#deviceId, now }).statement);
  }

  /**
   * When the page opens: prune old keys, change the key if it is 30 days old, then send a new statement that waits.
   * `owner` is {device_id, enc_pk} of the pinned owner (null before the pair is complete: nothing is sent then, and
   * the statement waits). `push(envelope)` resolves when the relay accepted it (C31's connection). A push that
   * fails does not throw here: `sent` is false and the statement waits. Returns {rotated, pruned, sent}.
   */
  async maintain({ now = Date.now(), owner = null, push = null } = {}) {
    const { rotated, pruned } = await this.#locked(async () => {
      const p = this.#core.call('ring_prune', { device_id: this.#deviceId, now });
      if (p.pruned) await this.#storeRing(p.stored);
      const status = this.#core.call('ring_status', { device_id: this.#deviceId, now });
      if (!status.rotation_due) return { rotated: false, pruned: p.pruned };
      let made;
      try {
        made = await this.#core.newKeyWith(this.#key, { device_id: this.#deviceId, now });
      } catch (e) {
        this.#loadedStored = null; // the core may hold a ring that was not stored
        throw e;
      }
      // The new ring and the statement to send, in one write: a page closed in between sends it next time.
      await this.#storeRing(made.stored, { [RECORD.keyUpdate]: { statement: made.statement, envelope: null } });
      return { rotated: true, pruned: p.pruned };
    });
    let sent = false;
    if (owner && push) {
      try {
        sent = await this.sendKeyUpdate({ owner, push, now });
      } catch {
        sent = false; // kept: tried again at the next maintain or sendKeyUpdate
      }
    }
    return { rotated, pruned, sent };
  }

  /**
   * Send the new statement that waits, if any, to the owner as `identity.update {enc_key}`. The sealed envelope is
   * kept, so a retry within 14 minutes pushes the same bytes (envelope.md § the outbox). An older one would meet the
   * relay's 15-minute clock window: it is replaced by a new `identity.update` with the same statement (a device may
   * send its current statement again, pairing.md § Key rotation; if both arrive, the owner already pinned it).
   * Returns true when the relay took it; a failed push throws and the statement stays.
   */
  async sendKeyUpdate({ owner, push, now = Date.now() }) {
    const pending = await this.#locked(async () => {
      const w = await this.#store.get(RECORD.keyUpdate);
      if (!w) return null;
      if (w.envelope && Number.isFinite(w.sealed_at) && now - w.sealed_at >= 0 && now - w.sealed_at < RESEAL_AFTER_MS) return w;
      const envelope = await this.#sealLocked({
        to: owner.device_id, recipient_enc_pk: owner.enc_pk, type: 'identity.update',
        body: { enc_key: w.statement }, ttl: KEY_UPDATE_TTL_S, now,
      });
      const next = { statement: w.statement, envelope, sealed_at: now };
      await this.#store.put({ [RECORD.keyUpdate]: next });
      return next;
    });
    if (!pending) return false;
    await push(pending.envelope);
    await this.#locked(async () => {
      const w = await this.#store.get(RECORD.keyUpdate);
      if (w && w.statement.kid === pending.statement.kid) await this.#store.put({ [RECORD.keyUpdate]: undefined });
    });
    return true;
  }

  /**
   * Open an envelope: one at a time across tabs, with the newest receiver state; the new state is stored before
   * this resolves. Returns the core's `open` result without its state. Refusals throw CoreError as the core gives them.
   * `joining_owner`: the owner named in an invite link this browser is getting in on (handshake 3, C67): only its
   * `invite.accept` and `invite.decline` open before the pair is saved.
   * @param {{ envelope: string, paired: string[], joining_inviter?: string|null, joining_owner?: string|null, now?: number }} args
   */
  async open({ envelope, paired, joining_inviter = null, joining_owner = null, now = Date.now() }) {
    return this.#locked(async () => {
      const rec = await this.#store.get(RECORD.receiver);
      if (!rec || !('state' in rec)) throw new KeyError('key.lost', 'the receiver state is gone');
      const opened = this.#core.call('open', {
        device_id: this.#deviceId, envelope, paired, joining_inviter, joining_owner, state: rec.state, now,
      });
      const { state, ...rest } = opened;
      await this.#store.put({ [RECORD.receiver]: { state } });
      return rest;
    });
  }

  /**
   * Seal a payload to a peer, signed by the device key. The `seq` for that peer is stored before sealing.
   * @param {{ to: string, recipient_enc_pk: string, type: string, body: object, ttl: number, reply_to?: string, now?: number }} args
   */
  async seal(args) {
    return this.#locked(() => this.#sealLocked(args));
  }

  async #sealLocked({ to, recipient_enc_pk, type, body, ttl, reply_to, now = Date.now() }) {
    const seqs = (await this.#store.get(RECORD.sendSeq)) ?? {};
    const seq = (Number.isSafeInteger(seqs[to]) ? seqs[to] : 0) + 1;
    await this.#store.put({ [RECORD.sendSeq]: { ...seqs, [to]: seq } });
    const payload = { seq, type, body };
    if (reply_to !== undefined) payload.reply_to = reply_to;
    return this.#core.sealWith(this.#key, { from: this.#deviceId, to, recipient_enc_pk, ts: now, ttl, payload });
  }

  /** `pair.remove {}` to the owner, 7 days: this device is leaving (Forget). */
  async sealLeaving({ owner, now = Date.now() }) {
    return this.#locked(() => this.#sealLocked({
      to: owner.device_id, recipient_enc_pk: owner.enc_pk, type: 'pair.remove', body: {}, ttl: LEAVE_TTL_S, now,
    }), { leaving: true });
  }

  /**
   * Under the lock (so no open or seal in another tab is half done): drop the keys from memory, close the store,
   * then run `wipe`. Used by forget.mjs.
   */
  async forget(wipe) {
    // Not #locked: a page that already lost its data must still be able to wipe.
    return this.#locks.request(LOCK_NAME, { mode: 'exclusive' }, async () => {
      this.#drop(false);
      this.#store.close();
      return wipe();
    });
  }
}
