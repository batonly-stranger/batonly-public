// What a screen reader says (C41, #1442): each moment is announced by the words already on screen when the card
// arrives, such as "Sam's agent has it. You can close this page." (Dee). One polite live region, words from the
// screen only; nothing on the first draw; the heading not said twice when focus has just gone to it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fake-dom.mjs';
import { mountHands } from '../hands-view.mjs';
import { moment } from '../moment.mjs';
import { spokenWords } from '../announce.mjs';

const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }, { text: ' trip.' }] };
const T = (t) => ({ id: 't1', cardId: 'trip-plan', versions: [], reason: null, cause: null, question: null, ...t });

function setup(task = null, ownerName = 'Sam') {
  const { doc, container } = createFakeDocument();
  const sent = [];
  let n = 0;
  const h = mountHands(container, { card: CARD, task, ownerName, agreed: '2026-12-15', send: (m) => sent.push(m), newId: () => `t${++n}`, matchMedia: () => ({ matches: true }) });
  const q = (s) => container.querySelector(s);
  return { doc, h, q, sent, said: () => q('.hands-said').textContent };
}

test('#1442\'s example, word for word', () => {
  const m = moment(T({ hand: 'agent', state: 'working' }), { ownerName: 'Sam', pieceTitle: null });
  assert.equal(spokenWords(m), "Sam's agent has it. You can close this page. The card comes back here.");
});

test('each moment says its heading, its line, its slip and the question, in that order, and nothing else', () => {
  const cases = [
    [T({ hand: 'agent', state: 'working' }), "Sam's agent has it. You can close this page. Your trip plan comes back here."],
    [T({ hand: 'owner', state: 'awaiting_owner' }), 'Sam has it. It starts when Sam says yes. You can close this page.'],
    [T({ hand: 'friend', state: 'waiting', reason: 'owner_off' }), "Still with you. Sam's agent is off right now. The card goes over by itself when it is back on."],
    [T({ hand: 'friend', state: 'question', question: 'Which dates?' }), "Back with you: one question. Sam's agent asks. Which dates?"],
    [T({ hand: 'friend', state: 'done' }), 'Back with you.'],
    [T({ hand: 'friend', state: 'not_done', cause: { code: 'limit_time' } }), 'Back with you: not done. It took longer than the 60 minutes Sam allows for one task.'],
    [T({ hand: 'friend', state: 'not_done', cause: { code: 'declined' } }), 'Back with you: not done. Sam declined.'],
    [T({ hand: 'friend', state: 'taken_back' }), ''],
  ];
  for (const [task, want] of cases) {
    assert.equal(spokenWords(moment(task, { ownerName: 'Sam', pieceTitle: 'Your trip plan' })), want, task.state);
  }
});

test('with no owner name: "your friend" and "your friend\'s agent", as on screen', () => {
  const m = moment(T({ hand: 'agent', state: 'working' }), { ownerName: null });
  assert.equal(spokenWords(m), "Your friend's agent has it. You can close this page. The card comes back here.");
});

test('the region: a polite status, always there, empty on the first draw', () => {
  const s = setup(T({ hand: 'agent', state: 'working' }));
  const r = s.q('.hands-said');
  assert.equal(r.getAttribute('role'), 'status');
  assert.equal(r.getAttribute('aria-live'), 'polite');
  assert.equal(r.getAttribute('aria-atomic'), 'true');
  assert.equal(s.said(), ''); // a card opened in a moment is read as the page is read
  // the line under the card is no longer a live region of its own: nothing is said twice
  assert.equal(s.q('.hands-line').getAttribute('aria-live'), null);
  assert.equal(s.q('.hands-line').getAttribute('role'), null);
});

test('the card comes back: its moment is announced in the words on screen', () => {
  const s = setup(T({ hand: 'agent', state: 'working' }));
  s.h.receive({ type: 'task', task: T({ hand: 'friend', state: 'question', question: 'Which dates?' }) });
  assert.equal(s.said(), "Back with you: one question. Sam's agent asks. Which dates?");
  assert.equal(s.said(), [s.q('.hands-heading'), s.q('.hands-slip-text'), s.q('.hands-question')].map((n) => n.textContent.replace(/([^.?])$/, '$1.')).join(' '));
});

test('a presence that changes nothing on screen says nothing again', () => {
  const s = setup(T({ hand: 'agent', state: 'working' }));
  s.h.receive({ type: 'task', task: T({ hand: 'friend', state: 'not_done', cause: { code: 'agent_failed' } }) });
  const first = s.said();
  s.h.receive({ type: 'presence', paused: false });
  assert.equal(s.said(), first);
});

test('a new name is said in the new words', () => {
  const s = setup(T({ hand: 'agent', state: 'working' }), null);
  s.h.receive({ type: 'presence', ownerName: 'Sam' });
  assert.equal(s.said(), "Sam's agent has it. You can close this page. Your trip plan comes back here.");
});

test('passed with the keyboard: focus stays on the page, and the agent\'s answer is announced in full', () => {
  const s = setup();
  s.q('.pass').focus();
  s.q('.pass').click();
  // between the pass and the engine's answer the card is on its way: no words, focus on "‹ All cards"
  assert.equal(s.doc.activeElement, s.q('.hands-back'));
  assert.equal(s.said(), '');
  s.h.receive({ type: 'task', task: T({ hand: 'agent', state: 'working' }) });
  assert.equal(s.said(), "Sam's agent has it. You can close this page. Your trip plan comes back here.");
});

test('focus just went to the heading (what the friend was on went): the region says the rest, not the heading again', () => {
  const s = setup(T({ hand: 'agent', state: 'working' }));
  s.q('.hands-take-back').focus();
  s.h.receive({ type: 'task', task: T({ hand: 'friend', state: 'question', question: 'Which dates?' }) });
  assert.equal(s.doc.activeElement, s.q('.hands-heading'));
  assert.equal(s.said(), "Sam's agent asks. Which dates?");
});
