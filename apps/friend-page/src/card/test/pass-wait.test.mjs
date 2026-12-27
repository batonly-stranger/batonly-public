import { test } from 'node:test';
import assert from 'node:assert/strict';
import { passWhere, CLOCK_GRACE_MS, NOT_THERE_YET, OWNER_HAS_IT, WAITED_TOO_LONG } from '../pass-wait.mjs';
import { words } from '../strings.mjs';

const H = 3600;
const ts = Date.UTC(2026, 11, 15, 14, 20);
const ttl = 72 * H; // what the page sealed the pass with
const at = (hours) => ts + hours * H * 1000;

test('a pass nothing has answered is still with the friend', () => {
  assert.equal(passWhere({ ts, ttl, now: at(1), mailboxRead: true }), NOT_THERE_YET);
});

test("the relay's receipt says the owner's computer has it", () => {
  assert.equal(passWhere({ ts, ttl, now: at(1), receipt: 'delivered' }), OWNER_HAS_IT);
  assert.equal(passWhere({ ts, ttl, now: at(1), receipt: 'acked' }), OWNER_HAS_IT);
});

test("an answer from the owner's computer settles it, whatever the clock says", () => {
  assert.equal(passWhere({ ts, ttl, now: at(100), answered: true, mailboxRead: true }), OWNER_HAS_IT);
  assert.equal(passWhere({ ts, ttl, now: at(100), receipt: 'acked', mailboxRead: true }), OWNER_HAS_IT);
  assert.equal(passWhere({ ts, ttl, now: at(1), answered: true, expired: true }), OWNER_HAS_IT);
});

test("the relay's expired notice ends the wait", () => {
  assert.equal(passWhere({ ts, ttl, now: at(72), expired: true }), WAITED_TOO_LONG);
  // A delivered receipt that was never acked does not outlast the notice.
  assert.equal(passWhere({ ts, ttl, now: at(72), receipt: 'delivered', expired: true }), WAITED_TOO_LONG);
});

test("the page's own clock ends the wait past ts + ttl and the grace, once its mailbox is read", () => {
  const end = at(72) + CLOCK_GRACE_MS;
  // The owner's computer still takes the envelope 5 minutes past its end.
  assert.ok(CLOCK_GRACE_MS > 5 * 60 * 1000);
  assert.equal(passWhere({ ts, ttl, now: at(72), mailboxRead: true }), NOT_THERE_YET);
  assert.equal(passWhere({ ts, ttl, now: end - 1, mailboxRead: true }), NOT_THERE_YET);
  assert.equal(passWhere({ ts, ttl, now: end, mailboxRead: true }), WAITED_TOO_LONG);
  assert.equal(passWhere({ ts, ttl, now: end, receipt: 'delivered', mailboxRead: true }), WAITED_TOO_LONG);
  // A page just opened again has not yet taken what waited for it: no verdict from the clock.
  assert.equal(passWhere({ ts, ttl, now: at(200) }), NOT_THERE_YET);
});

test('bad input is refused, not guessed', () => {
  assert.throws(() => passWhere({ ts, ttl: undefined, now: at(1) }));
  assert.throws(() => passWhere({ ts, ttl, now: at(1), receipt: 'queued' }));
});

test("the slip is Dee's, with or without the owner's name", () => {
  assert.equal(words('Sam').waitedTooLong, "Sam's agent was off for 3 days, so this card didn't go.");
  assert.equal(words(null).waitedTooLong, "Your friend's agent was off for 3 days, so this card didn't go.");
});
