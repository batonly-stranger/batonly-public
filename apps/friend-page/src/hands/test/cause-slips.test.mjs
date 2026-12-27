// The four causes with a slip of their own (C36 follow-up, #1437): each cause fed to the page gives its slip, never
// the unknown-cause slip; the price list offers no "Pass it again"; the two that point to the owner's notice say
// "... has a notice about it." now that the owner's notices list is in the app (OWNER_NOTICES_MERGED, PR 1669), and
// "Try again later." with the switch off. And the "Still with you" card that waited 72 hours, and a card stopped while
// the agent worked on it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { createFakeDocument } from './fake-dom.mjs';
import { mountHands } from '../hands-view.mjs';
import { MOMENT, moment } from '../moment.mjs';
import { OWNER_NOTICES_MERGED, handsWords } from '../strings.mjs';

const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }] };
const UNKNOWN = "This card didn't get done, and the page can't tell why.";

const CASES = [
  ['approval_timeout', "Sam didn't get to this card within a day, so it didn't go.", "Your friend didn't get to this card within a day, so it didn't go.", true],
  ['waited_too_long', "Sam's agent was off for 3 days, so this card didn't go.", "Your friend's agent was off for 3 days, so this card didn't go.", true],
  ['friends_key_failed', "Sam's agent can't work right now. Its AI account needs topping up or renewing, and Sam has a notice about it.", "Your friend's agent can't work right now. Its AI account needs topping up or renewing, and your friend has a notice about it.", true],
  ['friends_route_unset', "Sam's agent can't work right now. Sam has a notice about it.", "Your friend's agent can't work right now. Your friend has a notice about it.", false],
  ['friends_route_unknown', "Sam's agent can't work right now. Sam has a notice about it.", "Your friend's agent can't work right now. Your friend has a notice about it.", false],
];

function page(task, ownerName = 'Sam') {
  const { container } = createFakeDocument();
  const sent = [];
  let n = 0;
  mountHands(container, { card: CARD, task, ownerName, agreed: '2026-12-15', send: (m) => sent.push(m), newId: () => `t${++n}`, matchMedia: () => ({ matches: true }) });
  return { q: (s) => container.querySelector(s), sent };
}

// PR 1669 (C49 part 3) put the owner's notices list in the main window: its component is
// apps/desktop/src/components/OwnerNoticeList.svelte. While that file is in the tree the switch must be on (#1417,
// Steerer, 15 Dec), so the slips never say "Try again later." to a friend whose owner already has the notice.
const NOTICE_LIST = new URL('../../../../desktop/src/components/OwnerNoticeList.svelte', import.meta.url);

test("the owner's notices list is in the app (PR 1669), so the notice slips name the notice", () => {
  assert.ok(existsSync(NOTICE_LIST), 'the test looks for the owner\'s notices list where PR 1669 put it');
  assert.equal(OWNER_NOTICES_MERGED, true);
});

test('with the switch off, the notice slips say "Try again later."', () => {
  const w = handsWords('Sam', { noticesMerged: false });
  assert.equal(w.keyFailed, "Sam's agent can't work right now. Try again later.");
  assert.equal(w.priceListUnread, "Sam's agent can't work right now. Try again later.");
  const n = handsWords(null, { noticesMerged: false });
  assert.equal(n.keyFailed, "Your friend's agent can't work right now. Try again later.");
  assert.equal(n.priceListUnread, "Your friend's agent can't work right now. Try again later.");
});

for (const [code, named, unnamed, again] of CASES) {
  test(`${code}: its own slip on the page, with${again ? '' : 'out'} "Pass it again"`, () => {
    const task = { id: 'x', cardId: 'trip-plan', hand: 'friend', state: 'not_done', cause: { code }, versions: [] };
    const p = page(task);
    assert.equal(p.q('.hands-heading').textContent, 'Back with you: not done');
    assert.equal(p.q('.hands-slip').getAttribute('data-tone'), 'red');
    assert.equal(p.q('.hands-slip-text').textContent, named);
    assert.notEqual(p.q('.hands-slip-text').textContent, UNKNOWN);
    assert.equal(p.q('.hands-pass-again') !== null, again);
    if (again) {
      p.q('.hands-pass-again').click();
      assert.equal(p.sent.length, 1);
      assert.equal(p.sent[0].type, 'pass_card');
    }
    assert.equal(page(task, null).q('.hands-slip-text').textContent, unnamed);
  });
}

test('once the owner\'s notices are merged: "... has a notice about it." (one switch)', () => {
  const w = handsWords('Sam', { noticesMerged: true });
  assert.equal(w.keyFailed, "Sam's agent can't work right now. Its AI account needs topping up or renewing, and Sam has a notice about it.");
  assert.equal(w.priceListUnread, "Sam's agent can't work right now. Sam has a notice about it.");
  const n = handsWords(null, { noticesMerged: true });
  assert.equal(n.keyFailed, "Your friend's agent can't work right now. Its AI account needs topping up or renewing, and your friend has a notice about it.");
  assert.equal(n.priceListUnread, "Your friend's agent can't work right now. Your friend has a notice about it.");
});

test('"Still with you" goes over by itself; after 72 hours it comes back with the 3-day slip', () => {
  const waiting = moment({ id: 'x', hand: 'friend', state: 'waiting', reason: 'owner_off' }, { ownerName: 'Sam' });
  assert.equal(waiting.kind, MOMENT.STILL_WITH_YOU);
  assert.equal(waiting.line, "Sam's agent is off right now. The card goes over by itself when it is back on.");
  const back = moment({ id: 'x', hand: 'friend', state: 'not_done', cause: { code: 'waited_too_long' } }, { ownerName: 'Sam' });
  assert.equal(back.kind, MOMENT.BACK_NOT_DONE);
  assert.equal(back.slip.text, "Sam's agent was off for 3 days, so this card didn't go.");
});

test('a card the agent was working on when sharing went off does not wait: the stopped slip, front side up', () => {
  const m = moment({ id: 'x', hand: 'friend', state: 'not_done', cause: { code: 'agent_stopped' } }, { ownerName: 'Sam' });
  assert.notEqual(m.kind, MOMENT.STILL_WITH_YOU);
  assert.equal(m.slip.text, "Sam's agent stopped before it finished. Pass the card again.");
  assert.equal(m.face, 'f');
  assert.equal(m.editable, true);
});
