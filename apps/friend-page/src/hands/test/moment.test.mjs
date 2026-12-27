// The six moments as data (C36, #1437): whose hand, which words, which way forward.
import test from 'node:test';
import assert from 'node:assert/strict';
import { MOMENT, holderOf, moment } from '../moment.mjs';

const task = (state, more = {}) => ({ id: 't1', cardId: 'trip-plan', state, versions: [], ...more });
const HANDS = { working: 'agent', awaiting_owner: 'owner', waiting: 'friend', question: 'friend', done: 'friend', not_done: 'friend', taken_back: 'friend' };

test('a card not passed is in the friend\'s hand, front up, to change and pass', () => {
  const m = moment(null);
  assert.equal(m.kind, MOMENT.IN_HAND);
  assert.equal(m.holder, 'friend');
  assert.equal(m.face, 'f');
  assert.equal(m.editable, true);
  assert.equal(m.takeBack, false);
});

test('the holder is the engine\'s own word, so a card is never in two hands', () => {
  for (const [state, hand] of Object.entries(HANDS)) {
    assert.equal(moment(task(state, { hand })).holder, hand, state);
    assert.equal(holderOf(task(state)), hand, `${state} without a hand`);
  }
  // The engine's `hand` wins over what the state alone would say.
  assert.equal(moment(task('working', { hand: 'owner' })).holder, 'owner');
  assert.equal(holderOf({ state: 'nonsense' }), null);
});

test('"Sam\'s agent has it": the agent\'s glove, the close-this-page line, and Take it back', () => {
  const m = moment(task('working', { hand: 'agent' }), { ownerName: 'Sam', pieceTitle: 'Your trip plan' });
  assert.equal(m.kind, MOMENT.AGENT_HAS_IT);
  assert.equal(m.heading, "Sam's agent has it");
  assert.equal(m.line, 'You can close this page. Your trip plan comes back here.');
  assert.equal(m.takeBack, true);
  assert.equal(m.editable, false);
  assert.equal(m.other, 'agent');
});

test('"Sam has it": two gloves at the top, the owner\'s holds it; "It starts when Sam says yes. You can close this page."', () => {
  const m = moment(task('awaiting_owner', { hand: 'owner' }), { ownerName: 'Sam' });
  assert.equal(m.kind, MOMENT.OWNER_HAS_IT);
  assert.equal(m.other, 'owner');
  assert.equal(m.heading, 'Sam has it');
  assert.equal(m.line, 'It starts when Sam says yes. You can close this page.');
  assert.equal(m.takeBack, true);
  assert.equal(moment(task('awaiting_owner')).line, 'It starts when your friend says yes. You can close this page.');
  assert.equal(moment(task('awaiting_owner')).heading, 'Your friend has it');
});

test('"Still with you": the agent off, or the friend paused; the agent\'s glove grey', () => {
  for (const reason of ['owner_off', 'sharing_off']) {
    const m = moment(task('waiting', { reason }), { ownerName: 'Sam' });
    assert.equal(m.kind, MOMENT.STILL_WITH_YOU);
    assert.equal(m.heading, 'Still with you');
    assert.equal(m.line, "Sam's agent is off right now. The card goes over by itself when it is back on.");
    assert.equal(m.off, true);
    assert.equal(m.editable, false);
  }
  const p = moment(task('waiting', { reason: 'paused' }), { ownerName: 'Sam', paused: true });
  assert.equal(p.heading, 'Still with you');
  assert.equal(p.line, 'The six-word check did not pass, so your cards can\'t go. Ask Sam to check with you again.');
  assert.equal(moment(task('waiting', { reason: 'paused' })).line, 'The six-word check did not pass, so your cards can\'t go. Ask your friend to check with you again.');
  assert.equal(moment(task('waiting', { reason: 'owner_off' })).line, "Your friend's agent is off right now. The card goes over by itself when it is back on.");
});

test('"Back with you: one question": "Sam\'s agent asks", the question, a place to answer', () => {
  const m = moment(task('question', { question: 'Which dates?' }), { ownerName: 'Sam' });
  assert.equal(m.kind, MOMENT.BACK_QUESTION);
  assert.deepEqual(m.slip, { text: "Sam's agent asks", tone: 'ask' });
  assert.equal(m.question, 'Which dates?');
  assert.equal(m.takeBack, false);
});

test('"Back with you": turned over, with the piece', () => {
  const m = moment(task('done', { versions: [{ n: 1, text: 'x', tookSeconds: 180 }] }));
  assert.equal(m.kind, MOMENT.BACK_DONE);
  assert.equal(m.heading, 'Back with you');
  assert.equal(m.face, 'b');
  assert.equal(m.piece, true);
});

test('declined and stopped come back front side up with their slip, to change and pass again', () => {
  // Declined is a not-done card like any other (Dee, design record 3.3): the heading, the card front side up and the
  // friend's to change, the cause alone on the pale red slip, and the card's own Pass button (no "Pass it again").
  const d = moment(task('not_done', { cause: { code: 'declined' } }), { ownerName: 'Sam' });
  assert.equal(d.kind, MOMENT.BACK_NOT_DONE);
  assert.equal(d.heading, 'Back with you: not done');
  assert.equal(d.face, 'f');
  assert.equal(d.editable, true);
  assert.equal(d.passAgain, false);
  assert.deepEqual(d.slip, { text: 'Sam declined.', tone: 'red' });
  const anon = moment(task('not_done', { cause: { code: 'declined' } }));
  assert.equal(anon.heading, 'Back with you: not done');
  assert.equal(anon.slip.text, 'Your friend declined.');
  // The engine's own reason reads the same.
  assert.equal(moment(task('not_done', { cause: { code: 'approval_denied' } }), { ownerName: 'Sam' }).heading, 'Back with you: not done');
  // A pass the owner's computer refused as declined: the same not-done card.
  const r = moment(null, { ownerName: 'Sam', refused: { code: 'declined' } });
  assert.equal(r.heading, 'Back with you: not done');
  assert.deepEqual(r.slip, { text: 'Sam declined.', tone: 'red' });
  assert.equal(r.editable, true);
  const s = moment(task('not_done', { cause: { code: 'agent_stopped' } }), { ownerName: 'Sam' });
  assert.equal(s.slip.text, "Sam's agent stopped before it finished. Pass the card again.");
  assert.equal(s.editable, true);
  assert.equal(moment(task('not_done', { cause: { code: 'agent_stopped' } })).slip.text, "Your friend's agent stopped before it finished. Pass the card again.");
});

test('"Back with you: not done": the cause on a pale red slip and "Pass it again"; never while paused', () => {
  const t = moment(task('not_done', { cause: { code: 'limit_time' } }), { ownerName: 'Sam' });
  assert.equal(t.kind, MOMENT.BACK_NOT_DONE);
  assert.deepEqual(t.slip, { text: 'It took longer than the 60 minutes Sam allows for one task.', tone: 'red' });
  assert.equal(t.passAgain, true);
  const p = moment(task('not_done', { cause: { code: 'paused' } }), { ownerName: 'Sam', paused: true });
  assert.equal(p.slip.text, 'The six-word check did not pass, so your cards can\'t go. Ask Sam to check with you again.');
  assert.equal(p.passAgain, false);
  assert.equal(moment(task('not_done', { cause: { code: 'paused' } }), { paused: false }).passAgain, true);
  // Dee, 15 Dec: the agent failed, and a cause the page does not know; each with "Pass it again". Never only
  // "something went wrong".
  const f = moment(task('not_done', { cause: { code: 'agent_failed' } }), { ownerName: 'Sam' });
  assert.equal(f.slip.text, "Sam's agent couldn't finish this card.");
  assert.equal(f.passAgain, true);
  assert.equal(f.heading, 'Back with you: not done');
  assert.equal(moment(task('not_done', { cause: { code: 'agent_failed' } })).slip.text, "Your friend's agent couldn't finish this card.");
  const u = moment(task('not_done', { cause: { code: 'what' } }));
  assert.equal(u.slip.text, "This card didn't get done, and the page can't tell why.");
  assert.equal(u.passAgain, true);
  assert.equal(moment(task('not_done')).slip.text, "This card didn't get done, and the page can't tell why.");
});

test('Take it back in every moment where the card is not in the friend\'s hand (and while it waits to go)', () => {
  for (const [state, hand] of Object.entries(HANDS)) {
    const m = moment(task(state, { hand, cause: { code: 'agent_failed' } }));
    if (hand !== 'friend') assert.equal(m.takeBack, true, state);
    else assert.equal(m.takeBack, state === 'waiting', state);
  }
});

test('the cost limit: the card\'s words can be changed and it is passed again with its own button', () => {
  const m = moment(task('not_done', { cause: { code: 'limit_cost' } }), { ownerName: 'Sam' });
  assert.equal(m.kind, MOMENT.BACK_NOT_DONE);
  assert.equal(m.heading, 'Back with you: not done');
  assert.deepEqual(m.slip, { text: 'This was more work than Sam allows for one card. Ask for something smaller and pass it again.', tone: 'red' });
  assert.equal(m.editable, true);
  assert.equal(m.passAgain, false);
  assert.equal(moment(task('not_done', { cause: { code: 'limit_cost' } })).slip.text, 'This was more work than your friend allows for one card. Ask for something smaller and pass it again.');
  assert.doesNotMatch(m.slip.text, /[$€£]|\d/); // no money figure
});

test('"Take it back" reads "Don\'t send it" in "Still with you" only', () => {
  assert.equal(moment(task('waiting', { reason: 'owner_off' })).takeBackLabel, "Don't send it");
  assert.equal(moment(task('working')).takeBackLabel, 'Take it back');
  assert.equal(moment(task('awaiting_owner')).takeBackLabel, 'Take it back');
});

test('one question: its heading, the same place as "Back with you"', () => {
  assert.equal(moment(task('question', { question: 'q' })).heading, 'Back with you: one question');
});

test('a card with no piece title: "You can close this page. The card comes back here."', () => {
  assert.equal(moment(task('working')).line, 'You can close this page. The card comes back here.');
});

test('taken back: the friend\'s card again, front side up, as it was', () => {
  const m = moment(task('taken_back'));
  assert.equal(m.kind, MOMENT.IN_HAND);
  assert.equal(m.editable, true);
  assert.equal(m.slip, null);
});
