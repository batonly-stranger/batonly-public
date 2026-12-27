// BATONLY-DEV-ONLY-STAND-IN: development and test tool; never part of a released page or app.
// The friend's card (C34) builds the message the stand-in expects: the page's own code is never touched by the stand-in.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createStandIn } from '../engine.mjs';
import { CARDS } from '../fixtures.mjs';
import * as C from '../../../apps/friend-page/src/card/card-model.mjs';
import { checkFriendMessage, ERROR_CODE } from '../messages.mjs';

test('the friend card passes a card the stand-in accepts, and says the empty gap first', () => {
  const standIn = createStandIn({ stepMs: null });
  const got = [];
  standIn.subscribe((m) => got.push(m));
  standIn.send({ type: 'hello' });
  const cards = got.find((m) => m.type === 'cards').cards;
  const card = cards.find((c) => c.id === 'reply-draft'); // starts with an empty gap
  const draft = C.createDrafts().get(card);
  assert.equal(C.tryPass(card, draft, 't1'), null);
  C.setGap(draft, 'tone', 'friendly');
  const msg = C.tryPass(card, draft, 't1');
  assert.equal(checkFriendMessage(msg), null);
  standIn.send(msg);
  assert.equal(got.some((m) => m.type === 'error'), false);
  assert.ok(got.some((m) => m.type === 'task' && m.task.id === 't1'));
});

test('the stand-in itself refuses an empty gap that got past the page', () => {
  const standIn = createStandIn({ stepMs: null });
  const got = [];
  standIn.subscribe((m) => got.push(m));
  standIn.send({ type: 'hello' });
  standIn.send({ type: 'pass_card', id: 't2', cardId: 'reply-draft', gaps: { tone: '' } });
  assert.equal(got.find((m) => m.type === 'error').code, ERROR_CODE.GAP_EMPTY);
  assert.ok(CARDS.length > 0);
});
