// C17 (#1418): the owner's agent serves one friend at a time and someone else holds it. The friend's page says so in
// Dee's sentence (13 Dec), with and without the owner's name, and keeps the link (it is not used up).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createListState, screen, step } from '../list-model.mjs';
import { listWords } from '../strings.mjs';
import { CARDS_MSG, OFF, ON } from './harness.mjs';

const LENT = "Sam's agent is lent to someone else right now. Sam has a notice about it. Open this link again later.";
const LENT_NO_NAME =
  "Your friend's agent is lent to someone else right now. Your friend has a notice about it. Open this link again later.";

test("Dee's sentence, with the owner's name and without it", () => {
  assert.equal(listWords('Sam').lent, LENT);
  for (const name of [null, undefined, '', '  ']) assert.equal(listWords(name).lent, LENT_NO_NAME);
});

test('a page waiting to get in shows the one sentence, and nothing else', () => {
  for (const before of [[], [ON], [OFF]]) {
    let s = createListState({ ownerName: 'Sam' });
    for (const e of before) s = step(s, e);
    s = step(s, { type: 'agent_busy' });
    assert.deepEqual(screen(s), { kind: 'sentence', code: 'invite.agent_busy', text: LENT });
  }
  const noName = step(createListState({}), { type: 'agent_busy' });
  assert.equal(screen(noName).text, LENT_NO_NAME);
});

test('a friend already in is never shown it', () => {
  const s = step(step(createListState({ ownerName: 'Sam' }), CARDS_MSG), { type: 'agent_busy' });
  assert.equal(screen(s).kind, 'list');
  const kept = step(createListState({ ownerName: 'Sam', kept: CARDS_MSG }), { type: 'agent_busy' });
  assert.equal(screen(kept).kind, 'list');
});

test('an ending already shown stays; the link running out afterwards says so', () => {
  const appOnly = step(createListState({ ownerName: 'Sam', ending: 'invite.app_only' }), { type: 'agent_busy' });
  assert.equal(screen(appOnly).code, 'invite.app_only');
  const ranOut = step(step(createListState({ ownerName: 'Sam' }), { type: 'agent_busy' }), { type: 'link_expired' });
  assert.equal(screen(ranOut).code, 'invite.link_expired');
});
