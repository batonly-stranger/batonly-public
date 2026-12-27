// A gap of the real engine's cards (C67): no options, the friend types the words; the owner's hint shows while it is
// empty (card.md § How cards travel to the friend). The stand-in's gaps with options are unchanged.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { GAP_MAX_CHARS, createDrafts, toggleGap, tryPass, typeGap, view } from '../card-model.mjs';
import { mountCard } from '../card-view.mjs';
import { createFakeDocument } from './fake-dom.mjs';

const card = {
  id: 'trip',
  title: 'Trip planner',
  sentence: [{ text: 'Use Trip planner for ' }, { gap: 'g0', hint: 'what you need', options: [], value: '' }, { text: '.' }],
  allowsFile: false,
};

test('the model: a free gap, its hint, typing keeps it open, and an empty one is said before a pass', () => {
  const drafts = createDrafts();
  const d = drafts.get(card);
  const gap = view(card, d).parts[1];
  assert.equal(gap.free, true);
  assert.equal(gap.hint, 'what you need');
  assert.equal(tryPass(card, d, 'p1'), null);
  assert.ok(d.shownEmpty.has('g0'));
  toggleGap(d, 'g0');
  typeGap(d, 'g0', 'a week in Porto');
  assert.equal(d.openGap, 'g0');
  assert.ok(!d.shownEmpty.has('g0'));
  assert.deepEqual(tryPass(card, d, 'p1'), { type: 'pass_card', id: 'p1', cardId: 'trip', gaps: { g0: 'a week in Porto' }, notes: [] });
  assert.equal(GAP_MAX_CHARS, 500);
  // A gap with options is not free.
  assert.equal(view({ ...card, sentence: [{ gap: 'x', options: ['a'], value: 'a' }] }, createDrafts().get({ id: 'o', sentence: [{ gap: 'x', options: ['a'], value: 'a' }] })).parts[0].free, false);
});

test('the view: the hint on the empty gap, a text box when it opens, the words as text', () => {
  const { doc, container } = createFakeDocument();
  let passed = null;
  mountCard(container, card, { newId: () => 'p1', onPass: (m) => { passed = m; } });
  const gapButton = () => container.querySelector('.gap');
  assert.equal(gapButton().textContent, 'what you need');
  gapButton().click();
  const input = container.querySelector('.gap-input');
  assert.ok(input, 'a text box opens');
  assert.equal(input.getAttribute('maxlength'), '500');
  assert.equal(input.getAttribute('placeholder'), 'what you need');
  input.value = '<b>two</b> days';
  input.handlers.input.forEach((f) => f({}));
  assert.equal(input.handlers.change, undefined, 'leaving it does not close it (no redraw under Tab or Pass)');
  input.handlers.keydown.forEach((f) => f({ key: 'Enter' }));
  assert.equal(container.querySelector('.gap-input'), null, 'Enter closes it');
  assert.equal(gapButton().textContent, '<b>two</b> days');
  container.querySelector('.pass').click();
  assert.deepEqual(passed.gaps, { g0: '<b>two</b> days' });
  assert.ok(doc);
});
