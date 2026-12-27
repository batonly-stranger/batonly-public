import test from 'node:test';
import assert from 'node:assert/strict';
import { countsAsPass, createHold, dragFrame } from '../glove-model.mjs';
import { SLIDE } from '../tokens.mjs';

test('a drag starts only after 6 px of movement', () => {
  assert.equal(dragFrame(0), null);
  assert.equal(dragFrame(-5.9), null);
  assert.equal(dragFrame(5.9), null);
  assert.ok(dragFrame(-6));
});

test('sliding up follows the finger and shrinks the card: 1 - 0.58 * p, p = min(1, up / 235)', () => {
  const f = dragFrame(-117.5);
  assert.equal(f.y, -117.5);
  assert.ok(Math.abs(f.scale - (1 - 0.58 * 0.5)) < 1e-9);
  assert.ok(Math.abs(dragFrame(-1000).scale - 0.42) < 1e-9); // never smaller than 42%
});

test('sliding down is resisted: movement times 0.2, and the card does not shrink', () => {
  const f = dragFrame(100);
  assert.equal(f.y, 20);
  assert.equal(f.scale, 1);
});

test('a pass is a let-go MORE than 70 px above the start; down, or short of it, is not', () => {
  assert.equal(countsAsPass(-70), false);
  assert.equal(countsAsPass(-70.1), true);
  assert.equal(countsAsPass(-500), true);
  assert.equal(countsAsPass(-69), false);
  assert.equal(countsAsPass(500), false);
  assert.equal(countsAsPass(NaN), false);
  assert.equal(SLIDE.passPx, 70);
});

test('the card turns over once, on the way back only', () => {
  const h = createHold();
  assert.deepEqual(h.state(), { holder: 'friend', face: 'f' });
  let m = h.moveTo('agent');
  assert.deepEqual([m.from, m.to, m.turned, h.state().face], ['friend', 'agent', false, 'f']);
  m = h.moveTo('friend');
  assert.deepEqual([m.from, m.to, m.turned, h.state().face], ['agent', 'friend', true, 'b']);
  m = h.moveTo('owner'); // passed again from the back (a note): front side shows again
  assert.equal(h.state().face, 'f');
  m = h.moveTo('friend', 'f'); // "Take it back": the card comes back as it was, not turned
  assert.deepEqual([m.turned, h.state().face], [false, 'f']);
});

test('an unknown side is refused', () => {
  assert.throws(() => createHold().moveTo('somebody'));
});
