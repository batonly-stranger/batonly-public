// A change queued on a done card while the owner is off (C53 check 5, Tess, Windows): the off line stays, and there is
// no "Don't send it": the app can only queue a cancel behind a change nobody has taken, so the button did nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fake-dom.mjs';
import { mountHands } from '../hands-view.mjs';
import { moment } from '../moment.mjs';
import { pageTask, snapshotOf } from '../../engine/wire.mjs';

const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a trip.' }] };
const done = snapshotOf({ id: 'tsk-1', contextId: 'c1', status: { state: 'TASK_STATE_COMPLETED' }, artifacts: [{ name: 'Your trip plan', parts: [{ text: 'Day 1.' }] }] });
const queued = () => pageTask({ id: 'p1', cardId: 'trip-plan', tasks: [done], pending: { where: 'not_there_yet', change: true } });

test('pageTask: a queued change is waiting, owner off, marked queuedChange, version kept', () => {
  const t = queued();
  assert.deepEqual([t.hand, t.state, t.reason, t.queuedChange, t.versions.length], ['friend', 'waiting', 'owner_off', true, 1]);
});

test('a first pass waiting for the owner is not a queued change', () => {
  const t = pageTask({ id: 'p1', cardId: 'trip-plan', tasks: [], pending: { where: 'not_there_yet' } });
  assert.deepEqual([t.state, t.queuedChange], ['waiting', undefined]);
});

test('the moment: the off line and no take back for a queued change; a first pass keeps "Don\'t send it"', () => {
  const m = moment(queued(), { ownerName: 'Sam' });
  assert.equal(m.heading, 'Still with you');
  assert.equal(m.takeBack, false);
  const first = moment({ state: 'waiting', reason: 'owner_off' }, { ownerName: 'Sam' });
  assert.deepEqual([first.takeBack, first.takeBackLabel], [true, "Don't send it"]);
});

test('hands-view: "Still with you", the off line, and no take-back button', () => {
  const { container } = createFakeDocument();
  mountHands(container, { card: CARD, task: queued(), ownerName: 'Sam', paused: false, agreed: null, store: { get: async () => undefined, put: async () => {} }, send: () => {}, newId: () => 'n1', matchMedia: () => ({ matches: true }) });
  assert.match(container.textContent, /Still with you/);
  assert.match(container.textContent, /Sam's agent is off right now\. The card goes over by itself when it is back on\./);
  assert.equal(container.querySelector('.hands-take-back'), null);
  assert.doesNotMatch(container.textContent, /Don't send it/);
});
