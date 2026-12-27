// BATONLY-DEV-ONLY-STAND-IN: development and test tool; never part of a released page or app.
// C36 follow-up (#1437): the stand-in ends a card with each of the four causes, and the friend's table shows that
// cause's own slip; a card the agent was working on when sharing went off comes back stopped, not waiting.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createStandIn } from '../engine.mjs';
import { CARDS } from '../fixtures.mjs';
import { CAUSE } from '../messages.mjs';
import { mountHands } from '../../../apps/friend-page/src/hands/hands-view.mjs';
import { createFakeDocument } from '../../../apps/friend-page/src/hands/test/fake-dom.mjs';

const TRIP = CARDS.find((c) => c.id === 'trip-plan');

function table() {
  const standIn = createStandIn({ stepMs: null, ownerName: 'Sam' });
  const { container } = createFakeDocument();
  let n = 0;
  const h = mountHands(container, { card: TRIP, ownerName: 'Sam', agreed: '2026-12-15', send: (m) => standIn.send(m), newId: () => `t${++n}`, matchMedia: () => ({ matches: true }) });
  standIn.subscribe((m) => h.receive(m));
  standIn.send({ type: 'hello' });
  return { standIn, h, q: (s) => container.querySelector(s) };
}

test('each of the four causes: its own slip', () => {
  const cases = [
    [CAUSE.APPROVAL_TIMEOUT, (t) => t.standIn.control.setAskEachTask(true), "Sam didn't get to this card within a day, so it didn't go."],
    [CAUSE.WAITED_TOO_LONG, (t) => t.standIn.control.setComputerOn(false), "Sam's agent was off for 3 days, so this card didn't go."],
    [CAUSE.KEY_FAILED, () => {}, "Sam's agent can't work right now. Its AI account needs topping up or renewing, and Sam has a notice about it."],
    [CAUSE.ROUTE_UNSET, () => {}, "Sam's agent can't work right now. Sam has a notice about it."],
  ];
  for (const [code, before, slip] of cases) {
    const t = table();
    before(t);
    t.q('.pass').click();
    assert.equal(t.standIn.control.endWith('t1', code), true, code);
    assert.equal(t.q('.hands-slip-text').textContent, slip, code);
    assert.equal(t.q('.hands-pass-again') !== null, code !== CAUSE.ROUTE_UNSET, code);
  }
});

test('sharing switched off while the agent works: stopped at once, not "Still with you"', () => {
  const t = table();
  t.q('.pass').click();
  assert.equal(t.q('.hands-heading').textContent, "Sam's agent has it");
  t.standIn.control.setSharingOn(false);
  assert.notEqual(t.q('.hands-heading').textContent, 'Still with you');
  assert.equal(t.q('.hands-slip-text').textContent, "Sam's agent stopped before it finished. Pass the card again.");
});
