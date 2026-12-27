// Where a passed card is before the owner's computer answers it (C24, #1425; design note N5 case 2;
// card.md § Times on a card). Pure logic, no page needed: C36 draws the hands from it.
//
// The pass is a SendMessage in an envelope the page sealed itself, with its own clock as `ts` and the lifetime
// the engine gives a new task as `ttl` (72 hours: `envelope::default_ttl`, envelope.md § TTL). The wait is that
// envelope's: no number for it is kept here. Give the `ts` and `ttl` of the first envelope of the pass; a copy
// sealed again for the same pass does not start the wait over.
//
// - "owner_has_it": the owner's computer has the card. An answer from it about the pass (the SendMessage answer
//   or any event of the task), or the relay's `acked` receipt, settles it for good: the owner's computer took it
//   before the wait ran out. The relay's `delivered` receipt says so too while the wait lasts.
// - "waited_too_long": the relay's `expired` notice for the pass, or the page's own clock at or past
//   ts + ttl + CLOCK_GRACE_MS with nothing from the owner's computer. The owner's computer refuses the envelope
//   once its own clock is past ts + ttl + 5 minutes (envelope.md § Receiving, rule 6), so the two sides agree that
//   it did not go. The card stays in the friend's hand, front side up, with the slip words().waitedTooLong and
//   "Pass it again".
//   One case can still turn round: the owner's computer took the pass but never acked it, the relay sent the
//   `expired` notice, and the answer comes later. The answer is the truth, so the card moves to the owner's side;
//   C36 must not leave "Pass it again" pressable once an answer has come.
// - "not_there_yet": neither. The card is "Still with you".
//
// Receipts are best effort (the relay sends them only while the page is connected, relay.md § Receipts and notices), so a
// page that was closed learns from the answers waiting in its mailbox. `mailboxRead` says the page has taken
// everything that waited at the relay since it connected: until then its own clock decides nothing, so a card
// the owner's computer took is never shown as one that did not go.

// How far past ts + ttl the page's own clock must be before it decides by itself: the owner's computer still
// takes an envelope 5 minutes past its end (envelope.md § Receiving, rule 6; `SKEW_MS` in batonly-core), and
// 5 more minutes cover the page's clock being behind the relay's.
export const CLOCK_GRACE_MS = 10 * 60 * 1000;

export const NOT_THERE_YET = 'not_there_yet';
export const OWNER_HAS_IT = 'owner_has_it';
export const WAITED_TOO_LONG = 'waited_too_long';

export function passWhere({
  ts,
  ttl,
  now,
  answered = false,
  receipt = null,
  expired = false,
  mailboxRead = false,
}) {
  if (!Number.isFinite(ts) || !Number.isFinite(ttl) || !Number.isFinite(now)) {
    throw new Error('ts, ttl and now must be numbers');
  }
  if (receipt !== null && receipt !== 'delivered' && receipt !== 'acked') {
    throw new Error(`unknown receipt: ${receipt}`);
  }
  if (answered || receipt === 'acked') return OWNER_HAS_IT;
  if (expired) return WAITED_TOO_LONG;
  if (mailboxRead && now >= ts + ttl * 1000 + CLOCK_GRACE_MS) return WAITED_TOO_LONG;
  if (receipt === 'delivered') return OWNER_HAS_IT;
  return NOT_THERE_YET;
}
