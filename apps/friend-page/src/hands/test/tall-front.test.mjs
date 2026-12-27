// A card's front taller than its face (C41; Dee, 15 Dec): one finger scrolls the card, the slide is off and "or slide
// the card up" is not shown (it would be false); the Pass button stays. A front that fits keeps the slide and the hint.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fake-dom.mjs';
import { mountHands } from '../hands-view.mjs';

const CARD = { id: 'trip-plan', title: 'Plan a trip', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }, { text: ' trip.' }] };

function setup() {
  const { win, container } = createFakeDocument();
  const sent = [];
  let n = 0;
  mountHands(container, { card: CARD, ownerName: 'Sam', agreed: '2026-12-15', send: (m) => sent.push(m), newId: () => `t${++n}`, matchMedia: () => ({ matches: true }) });
  const q = (s) => container.querySelector(s);
  const size = (scroll, client) => { const b = q('.hands-card'); b.scrollHeight = scroll; b.clientHeight = client; };
  const slide = (dy) => {
    q('.crd').fire('pointerdown', { clientY: 400, pointerId: 1 });
    win.fire('pointermove', { clientY: 400 + dy, pointerId: 1 });
    win.fire('pointerup', { clientY: 400 + dy, pointerId: 1 });
  };
  return { q, sent, size, slide };
}

test('a front that fits: the slide and its hint', () => {
  const s = setup();
  s.size(280, 300);
  s.q('.add-note').click();
  assert.equal(s.q('.slide-hint')?.textContent, 'or slide the card up');
  assert.equal(s.q('.pass-stage').hasAttribute('data-no-slide'), false);
  s.slide(-140);
  assert.deepEqual(s.sent.map((m) => m.type), ['pass_card']);
});

test('a front taller than its face: no slide, no hint, the Pass button still passes; back to fitting, both return', () => {
  const s = setup();
  s.size(520, 300);
  s.q('.add-note').click(); // the card is drawn again, and measured
  assert.equal(s.q('.slide-hint'), null);
  assert.equal(s.q('.pass-stage').hasAttribute('data-no-slide'), true);
  s.slide(-140);
  assert.deepEqual(s.sent, []);
  assert.ok(s.q('.pass'));
  s.size(280, 300);
  s.q('.remove-note').click();
  assert.equal(s.q('.slide-hint')?.textContent, 'or slide the card up');
  assert.equal(s.q('.pass-stage').hasAttribute('data-no-slide'), false);
  s.q('.pass').click();
  assert.deepEqual(s.sent.map((m) => m.type), ['pass_card']);
});
