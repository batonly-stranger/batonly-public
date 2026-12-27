// "Forget this browser" (C32, #1433). In this order, all under one Web Lock (FORGET_LOCK):
//   0. Mark: write the "forget pending" mark (store.mjs), and wait until it is on disk. From here on the Forget
//      finishes even if the tab is closed or the browser crashes: every page start calls `finishForget` first, the
//      store refuses to open while the mark is there, and a tab that already holds the keys drops them at its next
//      call (friend-key.mjs). If the mark cannot be written, step 1 is skipped and the
//      wipe runs at once: the friend asked to forget, and the wipe matters more than telling the owner.
//   1. Tell the owner's computer that this device is leaving: `pair.remove {}` (7 days) pushed to the relay, then
//      the relay's `peers.remove`. One try, for at most 10 seconds (settings.mjs). The relay keeps the message for
//      the owner's computer while it is off. If the try fails or runs out of time, Forget goes on all the same
//      (Bob, 14 Dec): the friend asked to forget, and once the keys are gone the access cannot be used. The owner's
//      side then keeps a device that never comes back, until the 90 days or the relay's clean-up (N12) end it.
//      This comes before the wipe because it must be signed: `pair.remove` is sealed with this browser's device key,
//      and the relay's `peers.remove` needs a connection signed in with that key (relay.md § Device auth), so the
//      keys must still be there to send it.
//   2. Wipe: under the key lock, drop the keys from the core and from memory, close the store, and delete
//      everything the page's origin keeps in this browser (wipe.mjs), the mark last. This runs whatever step 1 did.
//      It throws only when the IndexedDB step (the keys and the cards) or the mark's delete failed; a localStorage,
//      sessionStorage or Cache Storage that could not be cleared comes back in `left`.
// Nothing is retried afterwards: there is no key left to sign with. The caller closes its relay connection.

import { FORGET_LOCK, LEAVE_WAIT_MS, LOCK_NAME } from './settings.mjs';
import { forgetMarked, setForgetMark } from './store.mjs';
import { wipeBrowser } from './wipe.mjs';

function locksOf(locks) {
  const l = locks ?? globalThis.navigator?.locks;
  return l && typeof l.request === 'function' ? l : null;
}

// Under the Forget lock when the browser has Web Locks.
function underForgetLock(l, f) {
  return l ? l.request(FORGET_LOCK, { mode: 'exclusive' }, f) : f();
}

/**
 * @param {object} args
 * @param {import('./friend-key.mjs').FriendKey|null} args.friendKey null when this browser's keys are already lost
 * @param {{device_id: string, enc_pk: string}|null} args.owner the pinned owner, or null when there is none
 * @param {{ push(envelope: string, opts: {signal: AbortSignal}): Promise<void>,
 *           removePeer(deviceId: string, opts: {signal: AbortSignal}): Promise<void> }|null} args.relay C31's connection
 * @param {() => Promise<void>} [args.wipe]
 * @param {() => Promise<void>} [args.mark] writes the "forget pending" mark (setForgetMark by default)
 * @param {number} [args.waitMs]
 * @param {LockManager} [args.locks]
 * @returns {Promise<{told: boolean, marked: boolean, left: string[]}>} whether the relay took the leaving message,
 *   whether the mark was written first, and the stores besides IndexedDB the wipe could not clear (wipe.mjs). Throws
 *   the wipe's WipeError when the IndexedDB step or the mark's delete failed.
 */
export async function forgetBrowser({
  friendKey, owner, relay, wipe = wipeBrowser, mark = () => setForgetMark(), waitMs = LEAVE_WAIT_MS, locks,
}) {
  const l = locksOf(locks);
  return underForgetLock(l, async () => {
    let marked = false;
    try {
      await mark();
      marked = true;
    } catch {
      // Not written: no tell, so nothing can stop the wipe halfway through a 10-second wait.
    }

    let told = false;
    if (marked && friendKey && !friendKey.forgotten && owner && relay) {
      const stop = new AbortController();
      let timer;
      const late = new Promise((_, fail) => {
        timer = setTimeout(() => {
          stop.abort();
          fail(new Error('leave.timeout'));
        }, waitMs);
      });
      // Each step first checks the time is not up, so nothing reaches the relay after the wipe began.
      const tell = (async () => {
        stop.signal.throwIfAborted();
        const envelope = await friendKey.sealLeaving({ owner });
        stop.signal.throwIfAborted();
        await relay.push(envelope, { signal: stop.signal });
        stop.signal.throwIfAborted();
        await relay.removePeer(owner.device_id, { signal: stop.signal });
      })();
      tell.catch(() => {}); // a late failure after the time ran out is not reported
      try {
        await Promise.race([tell, late]);
        told = true;
      } catch {
        stop.abort();
      } finally {
        clearTimeout(timer);
      }
    }

    let wiped;
    if (friendKey) {
      wiped = await friendKey.forget(wipe);
    } else if (l) {
      wiped = await l.request(LOCK_NAME, { mode: 'exclusive' }, () => wipe());
    } else {
      wiped = await wipe();
    }
    return { told, marked, left: wiped?.left ?? [] };
  });
}

/**
 * The first thing every page start does, before it opens the store, loads a key, seals, or connects to the relay:
 * if a Forget was cut short (the tab closed or the browser crashed after the mark), finish its wipe. Nothing is sent
 * to the owner: the keys of a Forget are not used again. Waits for a Forget still running in another tab.
 * Never throws. Resolves to:
 *   - null: there was no Forget to finish; the page starts as usual.
 *   - {forgotten: true, left}: the keys and the cards are gone and the mark with them; the page shows
 *     `showForgotten(page)` (forget-view.mjs) and does nothing else. `left` names the stores besides IndexedDB that
 *     could not be cleared (wipe.mjs); they hold no key and no card, and do not keep the mark.
 *   - {forgotten: false, failed}: the IndexedDB step failed, or the mark could not be read or deleted, so the keys may
 *     still be there. The page does nothing else, and does not say the cards are gone; it offers to try again, or to
 *     clear this site's data in the browser's settings. The mark was not deleted, so the next start tries again.
 *     `failed` names what failed: 'indexeddb' or 'mark' is the reason; it may also list the other stores (wipe.mjs).
 * @param {{ marked?: () => Promise<boolean>, wipe?: () => Promise<{left?: string[]}|void>, locks?: LockManager }} [args]
 * @returns {Promise<null | {forgotten: true, left: string[]} | {forgotten: false, failed: string[]}>}
 */
export async function finishForget({ marked = () => forgetMarked(), wipe = wipeBrowser, locks } = {}) {
  const l = locksOf(locks);
  try {
    if (!(await marked())) return null;
    // Asked again under the locks: a Forget this one waited for may have finished, and a new link opened since may
    // have made new keys, which a second wipe would take. Either way the earlier Forget is done.
    const wipeIfMarked = async () => ((await marked()) ? wipe() : undefined);
    const wiped = await underForgetLock(l, () => (l ? l.request(LOCK_NAME, { mode: 'exclusive' }, wipeIfMarked) : wipeIfMarked()));
    return { forgotten: true, left: wiped?.left ?? [] };
  } catch (e) {
    // No list: the mark could not be read (the wipe's own failures always come with one).
    return { forgotten: false, failed: Array.isArray(e?.failed) ? e.failed : ['mark'] };
  }
}
