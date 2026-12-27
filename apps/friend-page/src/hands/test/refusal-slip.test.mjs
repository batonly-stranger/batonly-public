// The slip of a refused pass is the one the card-causes table has for its cause (C51), the same as a not-done card
// with that cause shows (Dee: the cause slip shows when the table knows the cause). A cause it has no slip for keeps
// "... didn't take this card, and the page can't tell why." No words of ours: every sentence is the table's.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fake-dom.mjs';
import { mountHands } from '../hands-view.mjs';
import { CARD_CAUSES, ownCauseSlip } from '../card-causes.mjs';
import { moment, refusalSlip } from '../moment.mjs';
import { handsWords } from '../strings.mjs';

const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }, { text: ' trip.' }] };

function setup(ownerName = 'Sam') {
  const { container } = createFakeDocument();
  const sent = [];
  let n = 0;
  const h = mountHands(container, { card: CARD, ownerName, agreed: '2026-12-15', send: (m) => sent.push(m), newId: () => `t${++n}`, matchMedia: () => ({ matches: true }) });
  const q = (s) => container.querySelector(s);
  const refuse = (code) => h.receive({ type: 'error', replyTo: sent.at(-1).id, code });
  return { h, q, refuse, said: () => q('.hands-said').textContent };
}
const notDoneSlip = (code, ownerName) => moment({ state: 'not_done', hand: 'friend', cause: { code } }, { ownerName }).slip.text;

test('every code the table words or maps to a slip: a refusal shows the slip a not-done card with it shows, with and without a name', () => {
  for (const owner of ['Sam', null]) {
    const w = handsWords(owner);
    for (const [code, e] of Object.entries(CARD_CAUSES)) {
      if ('notCard' in e) continue;
      const slip = refusalSlip(code, w, owner);
      assert.equal(slip, notDoneSlip(code, owner), `${code} ${owner}`);
      if ('cause' in e) assert.equal(slip, ownCauseSlip(code, owner), code);
    }
  }
});

test('Dee\'s sentence for grant_revoked on a refused pass, through the page', () => {
  const s = setup();
  s.q('.pass').click();
  s.refuse('grant_revoked');
  assert.equal(s.q('.hands-slip-text').textContent, "Sam's agent isn't lent to you any more. Ask Sam if you still need it.");
  assert.equal(s.q('.hands-slip').getAttribute('data-tone'), 'red');
  assert.equal(s.said(), "Sam's agent isn't lent to you any more. Ask Sam if you still need it.");
  const n = setup(null);
  n.q('.pass').click();
  n.refuse('grant_revoked');
  assert.equal(n.q('.hands-slip-text').textContent, "Your friend's agent isn't lent to you any more. Ask your friend if you still need it.");
});

test("concurrency_limit on a refused pass: Dee's sentence without a number, under \"Still with you\", no Copy details", () => {
  const s = setup();
  s.q('.pass').click();
  s.refuse('concurrency_limit');
  const text = "Sam's agent has all the cards it can take right now. Pass this one again in a little while.";
  assert.equal(s.q('.hands-slip-text').textContent, text);
  assert.equal(s.h.moment().heading, 'Still with you');
  assert.equal(s.q('.hands-copy-details'), null);
  assert.ok(s.q('.pass'));
});

test('a code that never reaches a card, and one nobody knows, keep "... didn\'t take this card, and the page can\'t tell why."', () => {
  const never = Object.entries(CARD_CAUSES).filter(([, e]) => 'notCard' in e).map(([c]) => c);
  assert.ok(never.length > 20);
  for (const code of [...never, 'gap_empty', 'unknown_card', 'constructor', null, undefined]) {
    assert.equal(refusalSlip(code ?? null, handsWords('Sam'), 'Sam', null), "Sam's agent didn't take this card, and the page can't tell why.", String(code));
    assert.equal(refusalSlip(code ?? null, handsWords(null), null, null), "Your friend's agent didn't take this card, and the page can't tell why.", String(code));
  }
});

test('announced once, as before: the cause slip is read out once and not again while nothing on screen changes', () => {
  const s = setup();
  s.q('.pass').click();
  s.refuse('grant_expired');
  const once = s.said();
  assert.equal(once, "Sam's agent isn't lent to you any more. Ask Sam if you still need it.");
  s.h.receive({ type: 'presence', paused: false });
  assert.equal(s.said(), once);
});
