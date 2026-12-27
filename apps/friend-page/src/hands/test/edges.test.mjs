// The table's edges (C36): focus after a pass, the answer box kept while other news comes, no second press, a
// refused pass that leaves the terms line as it was, and "Pass it again" with no words kept.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createFakeDocument } from './fake-dom.mjs';
import { mountHands } from '../hands-view.mjs';
import { TERMS_DATE, TERMS_RECORD } from '../terms-agree.mjs';

const CARD = { id: 'trip-plan', title: 'Plan a trip', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }] };
const ELSE = { id: 'something-else', title: 'Something else' };

function setup({ card = CARD, task = null, agreed = null, records = {} } = {}) {
  const { doc, win, container } = createFakeDocument();
  const sent = [];
  const kept = new Map(Object.entries(records));
  const store = { get: async (n) => kept.get(n), put: async (r) => { for (const [k, v] of Object.entries(r)) { if (v === undefined) kept.delete(k); else kept.set(k, v); } } };
  let n = 0;
  const h = mountHands(container, { card, task, agreed, store, ownerName: 'Sam', send: (m) => sent.push(m), newId: () => `t${++n}`, matchMedia: () => ({ matches: true }) });
  const q = (s) => container.querySelector(s);
  return { doc, win, h, q, sent, kept };
}
const tick = () => new Promise((r) => setImmediate(r));

test('after pressing Pass, focus is not lost to the page\'s top', () => {
  const s = setup({ agreed: TERMS_DATE });
  s.q('.pass').focus();
  s.q('.pass').click();
  assert.equal(s.sent.length, 1);
  assert.equal(s.doc.activeElement, s.q('.hands-back'));
  s.h.receive({ type: 'task', task: { id: 't1', hand: 'agent', state: 'working', versions: [] } });
  assert.equal(s.doc.activeElement, s.q('.hands-back')); // still inside the screen; nothing pulls it away
});

test('the answer box keeps its element, words and focus while a presence comes in', () => {
  const s = setup({ task: { id: 'x', hand: 'friend', state: 'question', question: 'When?', versions: [] } });
  const box = s.q('.hands-answer');
  box.focus();
  box.value = 'May';
  box.fire('input');
  s.h.receive({ type: 'presence', reachable: true, sharingOn: true, paused: false, ownerName: 'Sam' });
  assert.equal(s.q('.hands-answer'), box);
  assert.equal(s.doc.activeElement, box);
});

test('no second answer and no second take-back until the owner\'s computer answers', () => {
  const s = setup({ task: { id: 'x', hand: 'friend', state: 'question', question: 'When?', versions: [] } });
  s.q('.hands-answer').value = 'May';
  s.q('.hands-answer').fire('input');
  s.q('.hands-pass-back').click();
  s.q('.hands-pass-back').click();
  assert.equal(s.sent.length, 1);
  assert.equal(s.q('.hands-pass-back').disabled, true);
  s.h.receive({ type: 'error', replyTo: 'x', code: 'bad_state' });
  assert.equal(s.q('.hands-pass-back').disabled, false);
  const t = setup({ task: { id: 'y', hand: 'agent', state: 'working', versions: [] } });
  t.q('.hands-take-back').click();
  t.q('.hands-take-back').click();
  assert.deepEqual(t.sent, [{ type: 'take_back', id: 'y' }]);
});

test('a pass the owner\'s computer refused leaves the terms line and its record as they were', async () => {
  const s = setup();
  s.q('.pass').click();
  await tick();
  assert.deepEqual(s.kept.get(TERMS_RECORD), { date: TERMS_DATE });
  s.h.receive({ type: 'error', replyTo: 't1', code: 'bad_state' });
  await tick();
  assert.equal(s.kept.has(TERMS_RECORD), false);
  assert.equal(s.q('.terms-line').textContent, 'By passing this card you agree to the Terms.');
  const c = setup({ agreed: '2026-01-01', records: { [TERMS_RECORD]: { date: '2026-01-01' } } });
  c.q('.pass').click();
  c.h.receive({ type: 'error', replyTo: 't1', code: 'bad_state' });
  await tick();
  assert.deepEqual(c.kept.get(TERMS_RECORD), { date: '2026-01-01' });
  assert.match(c.q('.terms-line').textContent, /^The Terms have changed/);
});

test('"Pass it again" with no words kept (a reload): the card opens to be filled and passed', () => {
  const s = setup({ card: ELSE, agreed: TERMS_DATE, task: { id: 'x', hand: 'friend', state: 'not_done', cause: { code: 'agent_failed' }, versions: [] } });
  s.q('.hands-pass-again').click();
  assert.equal(s.sent.length, 0);
  assert.equal(s.q('.hands-pass-again'), null);
  assert.equal(s.q('.hands-card').hasAttribute('inert'), false);
  assert.equal(s.q('.hands-pass').hidden, false);
  s.q('.own-words').value = 'Help me pack.';
  s.q('.own-words').fire('input');
  s.q('.pass').click();
  assert.equal(s.sent.length, 1);
  assert.equal(s.sent[0].text, 'Help me pack.');
});

// How a press was made, as the table hears it (capture): a click's detail is 1 or more for a finger or a mouse, and 0
// for a key, a screen reader's activation or a script. (The fake page does not bubble events: the table is told.)
const pointerClick = (s, sel) => { s.q('.hands').fire('pointerup'); s.q('.hands').fire('click', { detail: 1 }); s.q(sel).click(); };
const keyClick = (s, sel) => { s.q('.hands').fire('keydown', { key: 'Enter' }); s.q('.hands').fire('click', { detail: 0 }); s.q(sel).click(); };
const atClick = (s, sel) => { s.q('.hands').fire('click', { detail: 0 }); s.q(sel).click(); };
const working = (s) => s.h.receive({ type: 'task', task: { id: 't1', hand: 'agent', state: 'working', versions: [] } });

test('#1791 (Dee): after a pass with a finger or a mouse, focus goes to the heading, never to "‹ All cards"', () => {
  const s = setup({ agreed: TERMS_DATE });
  s.q('.pass').focus(); // a browser that focuses a pressed button (Chromium)
  pointerClick(s, '.pass');
  assert.notEqual(s.doc.activeElement, s.q('.hands-back'), 'no ring on "‹ All cards" after a tap');
  working(s);
  assert.equal(s.doc.activeElement, s.q('.hands-heading')); // the heading, once it shows
});

test('#1791 (Randy): a tap in Safari, which focuses no pressed button: the heading still takes focus when it shows', () => {
  const s = setup({ agreed: TERMS_DATE });
  pointerClick(s, '.pass'); // nothing on the table had focus
  assert.equal(s.doc.activeElement, null);
  working(s);
  assert.equal(s.doc.activeElement, s.q('.hands-heading'));
});

test('#1791: a pass with the keyboard keeps C41\'s rule: focus on "‹ All cards", where its ring shows', () => {
  const s = setup({ agreed: TERMS_DATE });
  s.q('.pass').focus();
  keyClick(s, '.pass');
  assert.equal(s.doc.activeElement, s.q('.hands-back'));
});

test('#1791 (Randy): a screen reader\'s activation (no key, no pointer) after an earlier tap keeps C41\'s rule', () => {
  const s = setup({ agreed: TERMS_DATE });
  s.q('.hands').fire('pointerup'); // a tap somewhere earlier
  s.q('.hands').fire('click', { detail: 1 });
  s.q('.pass').focus();
  atClick(s, '.pass'); // the pass itself: a click with detail 0
  assert.equal(s.doc.activeElement, s.q('.hands-back'));
  working(s);
  assert.equal(s.doc.activeElement, s.q('.hands-back'), 'nothing pulls it to the heading later');
});

test('#1791 (Randy): a pass made by sliding the card up (a pointerup, no click) takes the heading too', () => {
  const s = setup({ agreed: TERMS_DATE });
  s.q('.crd').fire('pointerdown', { clientY: 400, pointerId: 1 });
  s.win.fire('pointermove', { clientY: 200, pointerId: 1 });
  s.q('.hands').fire('pointerup', { clientY: 200, pointerId: 1 }); // the table hears the release first (capture)
  s.win.fire('pointerup', { clientY: 200, pointerId: 1 });
  assert.equal(s.sent.filter((m) => m.type === 'pass_card').length, 1, 'the slide passed the card');
  working(s);
  assert.equal(s.doc.activeElement, s.q('.hands-heading'));
});

test('#1791 (Randy, nit): a pointer pass whose answer comes with no heading asks for none later', () => {
  const s = setup({ agreed: TERMS_DATE });
  pointerClick(s, '.pass');
  s.h.receive({ type: 'task', task: { id: 't1', hand: 'friend', state: 'taken_back', versions: [] } }); // no heading
  s.h.receive({ type: 'task', task: { id: 't1', hand: 'agent', state: 'working', versions: [] } }); // a later moment
  assert.notEqual(s.doc.activeElement, s.q('.hands-heading'), 'the old pass does not pull focus to a later heading');
});

test('#1791: after a pointer pass, focus the friend moved to another control of the table stays there', () => {
  const s = setup({ agreed: TERMS_DATE });
  pointerClick(s, '.pass');
  s.q('.hands-back').focus(); // the friend went to "‹ All cards" meanwhile
  working(s);
  assert.equal(s.doc.activeElement, s.q('.hands-back'));
});

test('#1791 (Dee): "‹ All cards" is a quiet purple link without a border, its press area 44 by 44 px', () => {
  const css = readFileSync(new URL('../hands.css', import.meta.url), 'utf8');
  const rule = css.split('\n').find((l) => l.startsWith('.hands .hands-back {')) ?? '';
  assert.match(rule, /color: var\(--gap-purple, #5546e8\); background: none; border: 0;/);
  assert.match(rule, /text-decoration: underline;/);
  assert.match(css, /\.hands \.hands-back, [^{]*\{ min-height: 2\.75rem; min-width: 2\.75rem; \}/);
  assert.doesNotMatch(css, /\.hands-back \{[^}]*border: 1px/);
});
