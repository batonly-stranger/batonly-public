// The engine's word on the face (C36): a card back with its piece and passed back with "Ask for a change" waits in the
// friend's hand front side up. The same hand, the other face: no move, no turn, still one hand.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHold } from '../glove-model.mjs';
import { mountPass } from '../pass-view.mjs';
import { createFakeDocument } from '../../hands/test/fake-dom.mjs';

test('setFace changes the face only', () => {
  const h = createHold({ holder: 'friend', face: 'b' });
  h.setFace('f');
  assert.deepEqual(h.state(), { holder: 'friend', face: 'f' });
  assert.throws(() => h.setFace('x'));
});

test('setHolder to the same hand with another face turns the card in place', () => {
  const { container } = createFakeDocument();
  const p = mountPass(container, { other: 'agent', matchMedia: () => ({ matches: true }) });
  const stage = container.querySelector('.pass-stage');
  p.setHolder('agent');
  p.setHolder('friend', 'b');
  assert.equal(stage.getAttribute('data-face'), 'b');
  p.setHolder('friend', 'f');
  assert.equal(stage.getAttribute('data-face'), 'f');
  assert.equal(stage.getAttribute('data-hold'), 'friend');
  assert.equal(p.holder(), 'friend');
  p.setHolder('friend'); // no face given: nothing changes
  assert.equal(stage.getAttribute('data-face'), 'f');
});
