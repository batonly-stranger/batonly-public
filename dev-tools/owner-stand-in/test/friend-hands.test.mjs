// BATONLY-DEV-ONLY-STAND-IN: development and test tool; never part of a released page or app.
// The six moments (C36) against the stand-in's engine: after every message the table shows the card in the one hand
// the engine says, and the page's own messages are ones the stand-in accepts. Lives on the stand-in's side so nothing
// under apps/ names the stand-in (scripts/ci/check-stand-in-stays-out.sh).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createStandIn, momentOf } from '../engine.mjs';
import { CARDS } from '../fixtures.mjs';
import { checkFriendMessage } from '../messages.mjs';
import { mountHands } from '../../../apps/friend-page/src/hands/hands-view.mjs';
import { createFakeDocument } from '../../../apps/friend-page/src/hands/test/fake-dom.mjs';

const TRIP = CARDS.find((c) => c.id === 'trip-plan');

function table({ ownerName = 'Sam' } = {}) {
  const standIn = createStandIn({ stepMs: null, ownerName });
  const { container } = createFakeDocument();
  let n = 0;
  const seen = [];
  const h = mountHands(container, {
    card: TRIP,
    ownerName,
    send: (m) => { assert.equal(checkFriendMessage(m), null, JSON.stringify(m)); standIn.send(m); },
    newId: () => `t${++n}`,
    matchMedia: () => ({ matches: true }),
  });
  standIn.subscribe((m) => {
    h.receive(m);
    if (m.type === 'task') seen.push(m.task);
  });
  standIn.send({ type: 'hello' });
  const q = (s) => container.querySelector(s);
  const held = () => container.querySelectorAll('.glove').filter((g) => g.hasAttribute('data-held')).map((g) => g.dataset.side);
  // The page and the engine agree, and one hand holds the card.
  const agree = (what) => {
    const t = standIn.control.state().tasks.find((x) => x.id === h.task()?.id);
    if (!t) return;
    assert.deepEqual(held(), [t.hand], `${what}: ${momentOf(t)}`);
  };
  return { standIn, h, q, held, agree, seen, container };
}

test('pass, agent has it, back with you, ask for a change, and back again', () => {
  const t = table();
  t.q('.pass').click();
  t.agree('passed');
  assert.equal(t.q('.hands-heading').textContent, "Sam's agent has it");
  assert.equal(t.q('.hands-line').textContent, 'You can close this page. Your trip plan comes back here.');
  t.standIn.control.advanceAll();
  t.agree('done');
  assert.equal(t.q('.hands-heading').textContent, 'Back with you');
  // "Done in …" is one grey line under the heading, outside the card (#1791, Dee; friend-page PR 1798).
  assert.equal(t.q('.hands-took').textContent, 'Done in 3 minutes.');
  assert.equal(t.q('.hands-took').hidden, false);
  t.q('.ask-change').click();
  t.q('.note-slip textarea').value = 'Shorter, please.';
  t.q('.note-slip textarea').fire('input');
  t.q('.ask-change').click();
  t.agree('change');
  assert.equal(t.q('.hands-heading').textContent, "Sam's agent has it");
  t.standIn.control.advanceAll();
  t.agree('version 2');
  assert.match(t.q('.version-line').textContent, /^Version 2 of 2/);
});

test('owner has it, then declined: front side up with "Sam declined." and passed again', () => {
  const t = table();
  t.standIn.control.setAskEachTask(true);
  t.q('.pass').click();
  t.agree('owner');
  assert.equal(t.q('.hands-heading').textContent, 'Sam has it');
  t.standIn.control.decline('t1');
  t.agree('declined');
  assert.equal(t.q('.hands-slip-text').textContent, 'Sam declined.');
  t.standIn.control.setAskEachTask(false);
  t.q('.pass').click();
  t.agree('again');
  assert.equal(t.h.task().id, 't2');
});

test('one question: answered, then done', () => {
  const t = table();
  t.standIn.control.setScenario('question');
  t.q('.pass').click();
  t.standIn.control.advanceAll();
  t.agree('question');
  assert.equal(t.q('.hands-slip-text').textContent, "Sam's agent asks");
  t.q('.hands-answer').value = 'In May';
  t.q('.hands-answer').fire('input');
  t.q('.hands-pass-back').click();
  t.agree('answered');
  t.standIn.control.advanceAll();
  t.agree('done');
  assert.equal(t.q('.hands-heading').textContent, 'Back with you');
});

test('still with you while the computer is off; the card goes over by itself when it is back', () => {
  const t = table();
  t.standIn.control.setComputerOn(false);
  t.q('.pass').click();
  t.agree('waiting');
  assert.equal(t.q('.hands-heading').textContent, 'Still with you');
  assert.equal(t.q('.hands-take-back').textContent, "Don't send it");
  assert.equal(t.q('.hands-line').textContent, "Sam's agent is off right now. The card goes over by itself when it is back on.");
  t.standIn.control.setComputerOn(true);
  t.agree('back on');
  assert.equal(t.q('.hands-heading').textContent, "Sam's agent has it");
});

test('the agent stopped: front side up with its slip; paused: no "Pass it again" until a new check matches', () => {
  const t = table();
  t.q('.pass').click();
  t.standIn.control.setSharingOn(false);
  t.agree('stopped');
  assert.equal(t.q('.hands-slip-text').textContent, "Sam's agent stopped before it finished. Pass the card again.");
  t.standIn.control.setSharingOn(true);
  t.q('.pass').click();
  t.standIn.control.setPaused(true);
  t.agree('paused');
  assert.equal(t.q('.hands-slip-text').textContent, "The six-word check did not pass, so your cards can't go. Ask Sam to check with you again.");
  assert.equal(t.q('.hands-pass-again'), null);
  t.standIn.control.setPaused(false);
  assert.equal(t.q('.hands-pass-again').textContent, 'Pass it again');
  t.q('.hands-pass-again').click();
  t.agree('passed again');
  assert.equal(t.h.task().id, 't3');
});

test('Take it back from the agent\'s hand and from the owner\'s', () => {
  const t = table();
  t.q('.pass').click();
  t.q('.hands-take-back').click();
  t.agree('taken back');
  assert.equal(t.q('.hands-card').hasAttribute('inert'), false);
  t.standIn.control.setAskEachTask(true);
  t.q('.pass').click();
  t.agree('owner');
  t.q('.hands-take-back').click();
  t.agree('taken back from the owner');
  assert.deepEqual(t.held(), ['friend']);
});

test('not done: the agent failed, "Pass it again"; the cost limit, the card changed and passed with its own button', () => {
  const t = table();
  t.standIn.control.setScenario('fail', 'agent_failed');
  t.q('.pass').click();
  t.standIn.control.advanceAll();
  t.agree('failed');
  assert.equal(t.q('.hands-heading').textContent, 'Back with you: not done');
  assert.equal(t.q('.hands-slip-text').textContent, "Sam's agent couldn't finish this card.");
  t.standIn.control.setScenario('fail', 'limit_cost');
  t.q('.hands-pass-again').click();
  t.agree('passed again');
  t.standIn.control.advanceAll();
  t.agree('cost limit');
  assert.equal(t.q('.hands-slip-text').textContent, 'This was more work than Sam allows for one card. Ask for something smaller and pass it again.');
  assert.equal(t.q('.hands-pass-again'), null);
  t.standIn.control.setScenario('done');
  t.q('.gap').click();
  t.container.querySelectorAll('.option').find((o) => o.textContent === 'month').click();
  t.q('.pass').click();
  t.agree('changed and passed');
  assert.equal(t.standIn.control.state().tasks.at(-1).id, 't3');
});

test('no name: "your friend" in every line', () => {
  const t = table({ ownerName: null });
  t.standIn.control.setAskEachTask(true);
  t.q('.pass').click();
  assert.equal(t.q('.hands-heading').textContent, 'Your friend has it');
  assert.equal(t.q('.hands-line').textContent, 'It starts when your friend says yes. You can close this page.');
});
