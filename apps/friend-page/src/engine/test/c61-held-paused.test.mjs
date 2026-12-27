// C61 (#1462): a card that arrives while the agent cannot take cards (sharing paused, or the shared agent's lockdown
// refuses) never started, and the friend is told the existing "off right now" words, never "stopped before it
// finished". A card that did start keeps Dee's C50 one slip; a card the page cannot prove never started does too.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { moment } from '../../hands/moment.mjs';
import { TASK_EXT, causeOf, pageTask, snapshotOf } from '../wire.mjs';

const meta = (m) => ({ metadata: { [TASK_EXT]: m } });
const task = (state, m = {}) => snapshotOf({ id: 'tsk-1', contextId: 'c1', status: { state: `TASK_STATE_${state}` }, ...meta({ card_id: 'tsk-1', version: 1, ...m }), artifacts: [] });
const rec = (tasks) => ({ id: 'p1', cardId: 'trip-planner', tasks, pending: null });
const slipOf = (t) => moment(pageTask(rec([t])), { ownerName: 'Sam' }).slip.text;

const OFF = "Sam's agent is off right now. Pass the card again later.";
const STOPPED = "Sam's agent stopped before it finished. Pass the card again.";
const NEVER = { reason: 'sharing_paused', received_at: '2026-12-17T11:07:00Z', ended_at: '2026-12-17T11:07:01Z' };

test('a held card that never started shows the off-right-now words', () => {
  const t = task('CANCELED', NEVER);
  assert.equal(pageTask(rec([t])).cause.code, 'sharing_paused');
  assert.equal(slipOf(t), OFF);
  assert.notEqual(slipOf(t), STOPPED);
});

test('a held card with no card_id but received_at shows the off-right-now words', () => {
  const t = snapshotOf({ id: 'tsk-1', contextId: 'c1', status: { state: 'TASK_STATE_CANCELED' }, ...meta({ reason: 'sharing_paused', received_at: NEVER.received_at, ended_at: NEVER.ended_at }), artifacts: [] });
  assert.equal(pageTask(rec([t])).cause.code, 'sharing_paused');
  assert.equal(slipOf(t), OFF);
  assert.notEqual(slipOf(t), STOPPED);
});

test('a card refused while sharing is paused (never started) shows the off-right-now words', () => {
  const t = task('REJECTED', NEVER);
  assert.equal(pageTask(rec([t])).cause.code, 'sharing_paused');
  assert.equal(slipOf(t), OFF);
  assert.notEqual(slipOf(t), STOPPED);
});

test('a card that started and was then paused keeps the stopped slip', () => {
  const t = task('CANCELED', { ...NEVER, wall_clock_started_at: '2026-12-17T11:07:00Z' });
  assert.equal(pageTask(rec([t])).cause.code, 'agent_stopped');
  assert.equal(slipOf(t), STOPPED);
});

test('when the page cannot tell whether the card started, it keeps the stopped slip', () => {
  for (const m of [
    { reason: 'sharing_paused' },
    { reason: 'sharing_paused', ended_at: '2026-12-17T11:07:01Z' },
    { reason: 'sharing_paused', received_at: '' },
    { reason: 'sharing_paused', received_at: 5 },
  ]) {
    assert.equal(slipOf(task('CANCELED', m)), STOPPED, JSON.stringify(m));
  }
  assert.equal(causeOf('TASK_STATE_CANCELED', undefined), null);
  assert.equal(causeOf('TASK_STATE_CANCELED', { reason: 'sharing_paused' }), 'agent_stopped');
});

test('the other stop reasons keep the stopped slip even with no start recorded', () => {
  for (const reason of ['canceled_by_provider', 'interrupted', 'runtime_unavailable', 'runtime_not_ready']) {
    assert.equal(slipOf(task('FAILED', { reason, received_at: NEVER.received_at })), STOPPED, reason);
  }
});

test('the slip says nothing of why the agent is off', () => {
  const t = task('CANCELED', { ...NEVER, code: 'runtime_setting_on', detail: 'dreaming is on' });
  const text = slipOf(t);
  assert.equal(text, OFF);
  assert.doesNotMatch(text, /dream|setting|lockdown|paus/i);
});
