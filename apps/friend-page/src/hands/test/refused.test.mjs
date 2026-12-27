// A pass the owner's computer refuses (C41; Dee, 15 Dec): the card comes back to the friend's hand with the cause on
// the pale red slip, the same slip a not-done card has (C51's words); a refusal with no cause the table knows says
// "Sam's agent didn't take this card, and the page can't tell why." The slip is announced once, when it appears.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fake-dom.mjs';
import { mountHands } from '../hands-view.mjs';
import { handsWords } from '../strings.mjs';

const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }, { text: ' trip.' }] };

function setup(ownerName = 'Sam') {
  const { container } = createFakeDocument();
  const sent = [];
  let n = 0;
  const h = mountHands(container, { card: CARD, ownerName, agreed: '2026-12-15', send: (m) => sent.push(m), newId: () => `t${++n}`, matchMedia: () => ({ matches: true }) });
  const q = (s) => container.querySelector(s);
  const refuse = (code) => h.receive({ type: 'error', replyTo: sent.at(-1).id, ...(code === undefined ? {} : { code }) });
  return { h, q, sent, refuse, said: () => q('.hands-said').textContent };
}

test('Dee\'s words, with and without a name', () => {
  assert.equal(handsWords('Sam').notTaken, "Sam's agent didn't take this card, and the page can't tell why.");
  assert.equal(handsWords(null).notTaken, "Your friend's agent didn't take this card, and the page can't tell why.");
});

test('a refusal with a cause the table knows: that cause\'s slip, pale red, the card in hand with its Pass button', () => {
  const s = setup();
  s.q('.pass').click();
  s.refuse('friends_key_failed');
  assert.equal(s.h.moment().holder, 'friend');
  assert.equal(s.h.moment().editable, true);
  assert.equal(s.q('.hands-slip').getAttribute('data-tone'), 'red');
  assert.equal(s.q('.hands-slip-text').textContent, handsWords('Sam').keyFailed);
  assert.ok(s.q('.pass'));
  assert.equal(s.said(), handsWords('Sam').keyFailed);
});

test('a refusal with no cause, or one the table does not know: "... didn\'t take this card ..."', () => {
  for (const code of [undefined, 'gap_empty', 'unknown_card', 'not_joined']) {
    const s = setup();
    s.q('.pass').click();
    s.refuse(code);
    assert.equal(s.q('.hands-slip-text').textContent, "Sam's agent didn't take this card, and the page can't tell why.", String(code));
  }
  const s = setup(null);
  s.q('.pass').click();
  s.refuse();
  assert.equal(s.q('.hands-slip-text').textContent, "Your friend's agent didn't take this card, and the page can't tell why.");
});

test('announced once: only the slip, and not again while nothing on screen changes', () => {
  const s = setup();
  s.q('.pass').click();
  s.refuse();
  const once = s.said();
  assert.equal(once, "Sam's agent didn't take this card, and the page can't tell why.");
  s.h.receive({ type: 'presence', paused: false });
  assert.equal(s.said(), once);
});

test('the next pass takes the slip away', () => {
  const s = setup();
  s.q('.pass').click();
  s.refuse();
  s.q('.pass').click();
  assert.equal(s.sent.filter((m) => m.type === 'pass_card').length, 2);
  s.h.receive({ type: 'task', task: { id: s.sent.at(-1).id, cardId: 'trip-plan', hand: 'agent', state: 'working', versions: [] } });
  assert.equal(s.q('.hands-slip').hidden, true);
});
