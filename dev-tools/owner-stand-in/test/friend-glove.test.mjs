// BATONLY-DEV-ONLY-STAND-IN: development and test tool; never part of a released page or app.
// The glove's sides (C35, apps/friend-page/src/glove) are the stand-in's hands. This test lives on the stand-in's side
// so nothing under apps/ names the stand-in (see scripts/ci/check-stand-in-stays-out.sh).
import test from 'node:test';
import assert from 'node:assert/strict';
import { HAND } from '../messages.mjs';
import { SIDES } from '../../../apps/friend-page/src/glove/glove-model.mjs';

test('the glove\'s sides are the stand-in\'s hands', () => {
  assert.deepEqual([...SIDES].sort(), Object.values(HAND).sort());
});
