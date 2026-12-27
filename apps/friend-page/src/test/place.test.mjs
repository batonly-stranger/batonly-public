// The page inside the app (C53, #1454; Dee, 16 Dec): a sentence naming this page or this browser names this window or
// this computer; nothing else changes, and the page's own words stay as they are.
import assert from 'node:assert/strict';
import { afterEach, test } from 'node:test';

import { words as cardWords } from '../card/strings.mjs';
import { ownCauseSlip } from '../hands/card-causes.mjs';
import { handsWords } from '../hands/strings.mjs';
import { inApp, pausedBySixWords, setPlace } from '../place.mjs';

afterEach(() => setPlace('page'));

test('the page is the default, and its words stay', () => {
  assert.equal(inApp(), false);
  const h = handsWords('Sam');
  assert.equal(h.closeThisPage('Your trip plan'), 'You can close this page. Your trip plan comes back here.');
  assert.equal(h.closeThisPage(''), 'You can close this page. The card comes back here.');
  assert.equal(h.startsWhenYes, 'It starts when Sam says yes. You can close this page.');
  assert.equal(ownCauseSlip('peer_unverified', 'Sam'), "Sam's agent can't take cards from this browser any more. Ask Sam for a new link.");
  assert.equal(ownCauseSlip('peer_key_unusable', 'Sam'), "Sam's agent can't send anything back to this browser. Ask Sam to remove you and send a new link.");
});

test("in the app: Dee's forms, word for word", () => {
  setPlace('app');
  const h = handsWords('Sam');
  assert.equal(h.closeThisPage('Your trip plan'), 'You can close this window. Your trip plan comes back here.');
  assert.equal(h.closeThisPage(null), 'You can close this window. The card comes back here.');
  assert.equal(h.startsWhenYes, 'It starts when Sam says yes. You can close this window.');
  assert.equal(ownCauseSlip('peer_unverified', 'Sam'), "Sam's agent can't take cards from this computer any more. Ask Sam for a new link.");
  assert.equal(ownCauseSlip('peer_key_rotated', 'Sam'), "Sam's agent can't take cards from this computer any more. Ask Sam for a new link.");
  assert.equal(ownCauseSlip('peer_key_unusable', 'Sam'), "Sam's agent can't send anything back to this computer. Ask Sam to remove you and send a new link.");
  const c = cardWords('Sam');
  assert.match(c.fileTooBig('notes.md'), /^notes\.md is too big to open here\. /);
  assert.equal(c.fileBrowserOut, "Sam's agent can't take cards from this computer any more. Ask Sam for a new link.");
});

test('in the app, a pause a six-word check lifts has its own sentence; without a name, "your friend"', () => {
  setPlace('app', { sixWordPair: true });
  assert.equal(pausedBySixWords(), true);
  assert.equal(
    ownCauseSlip('peer_unverified', 'Sam'),
    'Sam needs a six-word check with you first. Start one with Sam next to you or on a call, then pass the card again.',
  );
  assert.equal(
    ownCauseSlip('peer_unverified', null),
    'Your friend needs a six-word check with you first. Start one with your friend next to you or on a call, then pass the card again.',
  );
  // Only the pause: a key change still needs a new link.
  assert.equal(ownCauseSlip('peer_key_rotated', 'Sam'), "Sam's agent can't take cards from this computer any more. Ask Sam for a new link.");
  setPlace('page', { sixWordPair: true });
  assert.equal(pausedBySixWords(), false);
});
