// C53 (#1454), the owner's app only: a pass with no answer in `noAnswerAfterMs` goes back into the friend's hand with
// Dee's slip (17 Dec) and "Pass it again", which passes the same card (the same ID) again (Petra, 17 Dec). A late answer
// takes the card on as it says, and the slip goes. Off on the page in a browser. Fake clock: node's mock timers.
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fake-dom.mjs';
import { mountHands } from '../hands-view.mjs';
import { handsWords } from '../strings.mjs';
import { TERMS_DATE } from '../terms-agree.mjs';

const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }, { text: ' trip.' }] };
const WAIT = 90_000;

function setup({ ownerName = 'Sam', noAnswerAfterMs = WAIT } = {}) {
  const { container } = createFakeDocument();
  const sent = [];
  let n = 0;
  const h = mountHands(container, { card: CARD, ownerName, agreed: '2026-12-15', send: (m) => sent.push(m), newId: () => `t${++n}`, matchMedia: () => ({ matches: true }), noAnswerAfterMs });
  const q = (s) => container.querySelector(s);
  const passes = () => sent.filter((m) => m.type === 'pass_card');
  return { h, q, sent, passes, said: () => q('.hands-said')?.textContent ?? '' };
}

test.beforeEach(() => mock.timers.enable({ apis: ['setTimeout'] }));
test.afterEach(() => mock.timers.reset());

test('no answer in time: the card is back with the friend, with the slip and "Pass it again"', () => {
  const s = setup();
  s.q('.pass').click();
  assert.equal(s.passes().length, 1);
  assert.equal(s.h.moment().state, 'sent');
  mock.timers.tick(WAIT - 1);
  assert.equal(s.h.moment().state, 'sent');
  assert.equal(s.said(), '');
  mock.timers.tick(1);
  assert.equal(s.h.moment().holder, 'friend');
  assert.equal(s.h.moment().slip?.text, "Sam's agent didn't answer, so this card may not have reached it. Pass it again.");
  assert.equal(s.h.moment().slip?.text, handsWords('Sam').notAnswered);
  assert.equal(s.h.moment().passAgain, true);
  assert.equal(s.h.moment().editable, false);
  assert.ok(s.q('.hands-pass-again'));
});

test('with no name: "Your friend\'s agent"', () => {
  const s = setup({ ownerName: null });
  s.q('.pass').click();
  mock.timers.tick(WAIT);
  assert.equal(s.h.moment().slip?.text, "Your friend's agent didn't answer, so this card may not have reached it. Pass it again.");
});

test('"Pass it again" passes the same card: the same message, the same ID; and waits again', () => {
  const s = setup();
  s.q('.pass').click();
  mock.timers.tick(WAIT);
  s.q('.hands-pass-again').click();
  assert.equal(s.passes().length, 2);
  assert.equal(s.passes()[1].id, s.passes()[0].id);
  assert.deepEqual(s.passes()[1], s.passes()[0]);
  assert.equal(s.h.moment().state, 'sent');
  mock.timers.tick(WAIT);
  assert.equal(s.h.moment().slip?.text, handsWords('Sam').notAnswered);
});

test('a late answer: the card goes on as a sent card, and the slip goes', () => {
  const s = setup();
  s.q('.pass').click();
  const id = s.passes()[0].id;
  mock.timers.tick(WAIT);
  assert.ok(s.h.moment().slip);
  s.h.receive({ type: 'task', task: { id, cardId: CARD.id, hand: 'friend', state: 'waiting', reason: 'owner_off', versions: [], cause: null, question: null } });
  assert.equal(s.h.moment().state, 'waiting');
  assert.equal(s.h.moment().passAgain, false);
  assert.notEqual(s.h.moment().slip?.text, handsWords('Sam').notAnswered);
  assert.equal(s.q('.hands-pass-again'), null);
});

test('a late refusal: the refused slip, as for any refused pass', () => {
  const s = setup();
  s.q('.pass').click();
  const id = s.passes()[0].id;
  mock.timers.tick(WAIT);
  s.h.receive({ type: 'error', replyTo: id, code: 'send_failed' });
  assert.equal(s.h.moment().slip?.text, handsWords('Sam').notTaken);
  assert.equal(s.h.moment().editable, true);
});

test('an answer in time: no slip after the wait', () => {
  const s = setup();
  s.q('.pass').click();
  const id = s.passes()[0].id;
  s.h.receive({ type: 'task', task: { id, cardId: CARD.id, hand: 'agent', state: 'working', versions: [], cause: null, question: null } });
  mock.timers.tick(WAIT);
  assert.equal(s.h.moment().state, 'working');
  assert.equal(s.h.moment().slip, null);
});

test('off on the page in a browser: no wait, the card stays sent', () => {
  const s = setup({ noAnswerAfterMs: null });
  s.q('.pass').click();
  mock.timers.tick(10 * WAIT);
  assert.equal(s.h.moment().state, 'sent');
  assert.equal(s.h.moment().slip, null);
});

test('the table taken down: the wait ends with it', () => {
  const s = setup();
  s.q('.pass').click();
  s.h.destroy();
  mock.timers.tick(WAIT);
  assert.equal(s.passes().length, 1);
});

test('a late refusal after "Pass it again": the terms line is as before the first pass', () => {
  const { container } = createFakeDocument();
  const sent = [];
  const h = mountHands(container, { card: CARD, ownerName: 'Sam', agreed: null, send: (m) => sent.push(m), newId: () => 't1', matchMedia: () => ({ matches: true }), noAnswerAfterMs: WAIT });
  const termsBefore = container.querySelector('.terms-line')?.textContent ?? null;
  container.querySelector('.pass').click();
  mock.timers.tick(WAIT);
  container.querySelector('.hands-pass-again').click();
  h.receive({ type: 'error', replyTo: sent[0].id, code: 'send_failed' });
  assert.equal(container.querySelector('.terms-line')?.textContent ?? null, termsBefore);
  assert.notEqual(termsBefore, null);
});

test('waiting(): the pass a closed table hands to the next one; that one opens waiting and sends the same ID', () => {
  const a = setup();
  assert.equal(a.h.waiting(), null);
  a.q('.pass').click();
  const w = a.h.waiting();
  assert.deepEqual(w, { msg: a.passes()[0], noAnswer: false, agreedBefore: '2026-12-15' });
  a.h.destroy();
  const { container } = createFakeDocument();
  const sent = [];
  // The reopened table reads today's date from the store (the pass wrote it); the date from before it comes with `w`.
  const b = mountHands(container, { card: CARD, ownerName: 'Sam', agreed: TERMS_DATE, send: (m) => sent.push(m), newId: () => 'other', matchMedia: () => ({ matches: true }), noAnswerAfterMs: WAIT, waiting: w });
  assert.equal(b.moment().state, 'sent');
  mock.timers.tick(WAIT);
  assert.deepEqual(b.waiting(), { msg: w.msg, noAnswer: true, agreedBefore: '2026-12-15' });
  container.querySelector('.hands-pass-again').click();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].id, w.msg.id);
});

test('waiting {refused}: a pass refused while the card was closed opens with the refused slip, the card editable', () => {
  const { container } = createFakeDocument();
  const h = mountHands(container, { card: CARD, ownerName: 'Sam', agreed: '2026-12-15', send: () => {}, newId: () => 'x', matchMedia: () => ({ matches: true }), noAnswerAfterMs: WAIT, waiting: { refused: 'send_failed' } });
  assert.equal(h.moment().slip?.text, handsWords('Sam').notTaken);
  assert.equal(h.moment().editable, true);
  assert.equal(h.waiting(), null);
});

test('waiting carries the terms date from before the pass: a refusal on the reopened table puts that back', () => {
  const kept = new Map();
  const store = { get: async (k) => kept.get(k), put: async (r) => { for (const [k, v] of Object.entries(r)) { if (v === undefined) kept.delete(k); else kept.set(k, v); } } };
  const { container } = createFakeDocument();
  const sent = [];
  const h = mountHands(container, { card: CARD, ownerName: 'Sam', agreed: TERMS_DATE, store, send: (m) => sent.push(m), newId: () => 'x', matchMedia: () => ({ matches: true }), noAnswerAfterMs: WAIT, waiting: { msg: { type: 'pass_card', id: 'p1', cardId: CARD.id }, noAnswer: false, agreedBefore: null } });
  h.receive({ type: 'error', replyTo: 'p1', code: 'send_failed' });
  assert.equal(h.moment().slip?.text, handsWords('Sam').notTaken);
  assert.ok(container.querySelector('.terms-line'), 'the first-time terms line is back');
});

test('waiting {refused, agreedBefore}: the card opens with the refused slip and the terms line from before the pass', () => {
  const { container } = createFakeDocument();
  mountHands(container, { card: CARD, ownerName: 'Sam', agreed: TERMS_DATE, send: () => {}, newId: () => 'x', matchMedia: () => ({ matches: true }), noAnswerAfterMs: WAIT, waiting: { refused: 'send_failed', agreedBefore: null } });
  assert.ok(container.querySelector('.terms-line'));
});

test('the slip comes into view again when "Pass it again" comes under it (a pause that ends)', () => {
  const { container } = createFakeDocument();
  const h = mountHands(container, { card: CARD, ownerName: 'Sam', agreed: '2026-12-15', send: () => {}, newId: () => 'x', matchMedia: () => ({ matches: true }), noAnswerAfterMs: WAIT, paused: true });
  const seen = [];
  for (const cls of ['.hands-slip', '.hands-actions']) {
    const e = container.querySelector(cls);
    e.scrollIntoView = () => seen.push(cls);
  }
  container.querySelector('.pass').click();
  mock.timers.tick(WAIT);
  assert.equal(h.moment().passAgain, false); // paused: no "Pass it again"
  assert.deepEqual(seen, ['.hands-slip']);
  h.setPaused(false);
  assert.equal(h.moment().passAgain, true);
  assert.deepEqual(seen, ['.hands-slip', '.hands-slip', '.hands-actions']);
});
