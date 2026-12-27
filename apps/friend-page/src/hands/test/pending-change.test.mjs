// "Ask for a change" on a done card while the owner's computer is off (C53 check 5, Tess, Windows): the change waits
// as a new pass does, "Still with you" with the off line and "Don't send it", the earlier version kept.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fake-dom.mjs';
import { mountHands } from '../hands-view.mjs';
import { pageTask, snapshotOf } from '../../engine/wire.mjs';

const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a trip.' }] };
const done = snapshotOf({ id: 'tsk-1', contextId: 'c1', status: { state: 'TASK_STATE_COMPLETED' }, artifacts: [{ name: 'Your trip plan', parts: [{ text: 'Day 1.' }] }] });
const rec = (pending) => ({ id: 'p1', cardId: 'trip-plan', tasks: [done], pending });

test('a change waiting for the owner: still with the friend, off line, the version kept, no "Don\'t send it" (nothing can take it back)', () => {
  const t = pageTask(rec({ where: 'not_there_yet', change: true }));
  assert.deepEqual([t.hand, t.state, t.reason, t.versions.length], ['friend', 'waiting', 'owner_off', 1]);
  const { container } = createFakeDocument();
  mountHands(container, { card: CARD, task: t, ownerName: 'Sam', paused: false, agreed: null, store: { get: async () => undefined, put: async () => {} }, send: () => {}, newId: () => 'n1', matchMedia: () => ({ matches: true }) });
  const text = container.textContent;
  assert.match(text, /Still with you/);
  assert.match(text, /Sam's agent is off right now\. The card goes over by itself when it is back on\./);
  assert.equal(container.querySelector('.hands-take-back'), null);
});

test('the owner has the change: with the agent; waited too long: the slip; no change pending: the done card as before', () => {
  assert.deepEqual([pageTask(rec({ where: 'owner_has_it', change: true })).hand, pageTask(rec({ where: 'owner_has_it', change: true })).state], ['agent', 'working']);
  const late = pageTask(rec({ where: 'waited_too_long', change: true }));
  assert.deepEqual([late.state, late.cause, late.versions.length], ['not_done', { code: 'waited_too_long' }, 1]);
  assert.equal(pageTask(rec(null)).state, 'done');
});
