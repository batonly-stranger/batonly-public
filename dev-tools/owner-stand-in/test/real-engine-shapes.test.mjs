// BATONLY-DEV-ONLY-STAND-IN: the stand-in, corrected to the real engine (C67, #1468): every cause it sends is one the
// page's real channel makes from the engine's own words, and its real-shaped card passes as the real one does.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { causeOf, pageTask } from '../../../apps/friend-page/src/engine/wire.mjs';
import { createDrafts, toggleGap, tryPass, typeGap } from '../../../apps/friend-page/src/card/card-model.mjs';
import { CARDS } from '../fixtures.mjs';
import { CAUSE, REAL_CAUSE } from '../messages.mjs';

test('each stand-in cause is what the real engine\'s reason and code give', () => {
  for (const code of Object.values(CAUSE)) {
    const real = REAL_CAUSE[code];
    assert.ok(real, code);
    if (real.notice) {
      assert.equal(pageTask({ id: 'p', cardId: 'c', tasks: [], pending: { where: 'waited_too_long' } }).cause.code, code);
      continue;
    }
    assert.equal(causeOf('TASK_STATE_FAILED', real), code, code);
  }
});

test('the real-shaped card: a free gap with the owner\'s hint and starting word', () => {
  const card = CARDS.find((c) => c.id === 'trip-planner');
  const d = createDrafts().get(card);
  assert.deepEqual(tryPass(card, d, 't1').gaps, { g0: 'a weekend by the sea' });
  toggleGap(d, 'g0');
  typeGap(d, 'g0', 'two days in Porto');
  assert.deepEqual(tryPass(card, d, 't2').gaps, { g0: 'two days in Porto' });
});
