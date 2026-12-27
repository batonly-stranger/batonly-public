// The friend's key in the browser (C32, #1433): every fixed value of this folder, in one named place.

/** The page origin's IndexedDB database for what it keeps, and its one object store (keys out of line). */
export const DB_NAME = 'batonly-friend';
export const DB_VERSION = 1;
export const STORE = 'kv';

/** Every IndexedDB database the page itself uses, by name. Forget deletes each of these by name, whether or not the
 *  browser can list its databases. A module that adds a database adds its name here. */
export const DB_NAMES = Object.freeze([DB_NAME]);

/** The "forget pending" mark: a database of its own, written (durably) before Forget tells the owner, and deleted
 *  only once everything else is gone. While it is there, every page start finishes the wipe first (forget.mjs). */
export const FORGET_DB = 'batonly-friend-forget';
export const FORGET_STORE = 'mark';

/** The records in it. Everything the page keeps lives in this store, so "Forget this browser" has one place to wipe. */
export const RECORD = Object.freeze({
  identity: 'identity', // {device_id, key}: the Ed25519 device key, a CryptoKey the page cannot export (N8)
  ring: 'ring', // {stored}: the X25519 key ring the core exported (N8)
  receiver: 'receiver', // {state}: the receiver state `open` returned last (seen set and seq)
  sendSeq: 'send-seq', // {[peer device ID]: last seq sent} (envelope.md § payload: persisted before sending)
  keyUpdate: 'key-update', // {statement, envelope, sealed_at}: a new key's statement not yet accepted by the relay
});

/** The Web Lock that makes one open, one seal and one key change at a time across the page's tabs. */
export const LOCK_NAME = 'batonly-friend-key';

/** The Web Lock a running Forget holds, from its mark to the end of its wipe. A page start that finds the mark waits
 *  for it, so it does not cut short a Forget still running in another tab; a closed or crashed tab lets go of it. */
export const FORGET_LOCK = 'batonly-friend-forget';

/** envelope.md § TTL: `identity.update` and `pair.remove` both live 7 days. */
export const KEY_UPDATE_TTL_S = 7 * 24 * 60 * 60;
export const LEAVE_TTL_S = 7 * 24 * 60 * 60;

/** A kept envelope older than this is sealed anew: the relay takes an envelope's `ts` within 15 minutes of its clock
 *  (relay.md § push, rule 5; envelope.md § the outbox: 14 minutes on A's side). */
export const RESEAL_AFTER_MS = 14 * 60 * 1000;

/** How long the wipe waits for one database to be deleted: another tab of the origin may hold it open. */
export const WIPE_DB_WAIT_MS = 5_000;

/** "Forget this browser" tries once to tell the owner's computer, for at most this long, then wipes anyway (Bob, 14 Dec). */
export const LEAVE_WAIT_MS = 10_000;
