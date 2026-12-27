// #1452 (C51): every documented task reason that can end a friend's card has an entry in CARD_CAUSES, and every entry
// that is not worded already or off the card has words (Dee's, batch 1 of 15 Dec, exactly). A code whose words are not
// given yet is an empty OPEN_ constant: "every entry with its own cause has its words" fails while any is empty.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CARD_CAUSES, COPIED, COPIED_MS, buttonOf, ownCauseSlip, pageCause } from '../card-causes.mjs';
import { MOMENT, moment } from '../moment.mjs';
import { handsWords } from '../strings.mjs';

const DOC = new URL('../../../../../docs/protocol/errors.md', import.meta.url);
const EXTRA = ['friends_key_failed', 'friends_route_unset', 'friends_route_unknown', 'friends_model_without_zero_retention', 'friends_models_refused'];

function section(md, heading) {
  const start = md.indexOf(`\n${heading}\n`);
  assert.ok(start > -1, heading);
  const rest = md.slice(start + heading.length + 2);
  const end = rest.indexOf('\n## ');
  return end < 0 ? rest : rest.slice(0, end);
}
function rows(sec) {
  return [...sec.matchAll(/^\| `([a-z0-9_.]+)` \|/gm)].map((m) => m[1]);
}
function documented() {
  const md = readFileSync(DOC, 'utf8');
  const reasons = rows(section(md, '## Task reasons'));
  const friends = [...rows(section(md, "## Friends' cards on the owner's key (B only, C16)")), ...rows(section(md, "## The owner's notices about friends' cards (B only, C16 part 4)"))];
  for (const c of EXTRA) assert.ok(friends.includes(c), c);
  return [...new Set([...reasons, ...EXTRA])].sort();
}

const entries = Object.entries(CARD_CAUSES);
const ownEntries = entries.filter(([, e]) => 'cause' in e);

test('has an entry for every documented reason, and none for a code the doc does not have', () => {
  const codes = documented();
  assert.ok(codes.length > 60);
  for (const c of codes) assert.ok(Object.hasOwn(CARD_CAUSES, c), `no entry for ${c}`);
  for (const [c] of entries) assert.ok(codes.includes(c), `${c} is not documented`);
});

test('lists its entries by code, sorted', () => {
  const keys = Object.keys(CARD_CAUSES);
  assert.deepEqual(keys, [...keys].sort());
});

test('an entry is worded already (as), off the card with its reason (notCard), or has its own cause', () => {
  for (const [c, e] of entries) {
    const kinds = ['as', 'notCard', 'cause'].filter((k) => k in e);
    assert.equal(kinds.length, 1, c);
    if ('notCard' in e) assert.ok(e.notCard.length > 10, c);
  }
});

test('a code worded already shows the slip of the page cause it names', () => {
  const w = handsWords('Sam');
  const slip = (code) => moment({ state: 'not_done', hand: 'friend', cause: { code } }, { ownerName: 'Sam' }).slip.text;
  for (const [c, e] of entries) {
    if (!('as' in e)) continue;
    assert.notEqual(slip(c), w.unknownCause, c);
    assert.equal(slip(c), slip(e.as), c);
  }
  assert.equal(slip('approval_denied'), w.declined);
  assert.equal(slip('interrupted'), w.stopped);
  assert.equal(pageCause('cap_spend'), 'limit_cost');
  assert.equal(pageCause('nobody'), 'nobody');
  assert.equal(pageCause('constructor'), 'constructor');
  // The same page behaviour as the cause itself.
  assert.equal(moment({ state: 'not_done', hand: 'friend', cause: { code: 'interrupted' } }).kind, MOMENT.IN_HAND);
  assert.equal(moment({ state: 'not_done', hand: 'friend', cause: { code: 'cap_spend' } }).editable, true);
});

// Fails while an OPEN_ constant is empty: the words come from Dee, and nobody else writes them.
test('every entry with its own cause has its words', () => {
  const open = ownEntries.filter(([, e]) => e.cause.trim() === '').map(([c]) => c);
  assert.deepEqual(open, [], `codes still waiting for Dee's words: ${open.join(', ')}`);
});

test('every own sentence names its button: again, change or none', () => {
  for (const [c, e] of ownEntries) assert.ok(['again', 'change', 'none'].includes(e.button), c);
});

test('the words name no command and no code, and are not "ask for help" alone', () => {
  for (const [c, e] of ownEntries) {
    assert.doesNotMatch(e.cause, /`|\bbatonly (pair|connector|agent|invite|service|doctor|setup)\b|\bthe connector\b| --[a-z]/i, c);
    assert.ok(!e.cause.includes(c), c);
    assert.ok(e.cause.replace(/ask for help\.?/gi, '').trim().length > 20, `${c}: "ask for help" alone`);
  }
});

// Dee's batch 1 (15 Dec), with "Sam" and "Sam's agent"; and the button of each.
const BATCH = {
  grant_unknown: ["Sam's agent isn't lent to you any more. Ask Sam for a new link if you need it.", 'none'],
  peer_unpaired: ["Sam's agent isn't lent to you any more. Ask Sam for a new link if you need it.", 'none'],
  grant_revoked: ["Sam's agent isn't lent to you any more. Ask Sam if you still need it.", 'none'],
  grant_expired: ["Sam's agent isn't lent to you any more. Ask Sam if you still need it.", 'none'],
  agent_not_shared: ["Sam's agent isn't lent to you any more. Ask Sam if you still need it.", 'none'],
  mode_not_allowed: ["Sam's agent isn't lent to you any more. Ask Sam if you still need it.", 'none'],
  skill_denied: ["Sam's agent doesn't offer this card any more. Pick another card from the list.", 'none'],
  skill_unknown: ["Sam's agent doesn't offer this card any more. Pick another card from the list.", 'none'],
  card_file_not_allowed: ["Sam's agent doesn't take a file with this card any more. Take the file off and pass it again.", 'change'],
  input_too_large: ["This card holds more than Sam's agent can take. Shorten it or take a file off, and pass it again.", 'change'],
  input_hidden_text: ["Some text on this card holds characters you can't see, and Sam's agent doesn't take them. Type that text in again, then pass the card.", 'change'],
  runtime_response_too_large: ['The piece was too large to come back. Ask for something shorter and pass it again.', 'change'],
  grant_outdated: ['Sam changed how the agent is lent while this card was on its way. Pass it again.', 'again'],
  provider_rotating: ["Sam's agent wasn't ready for a moment. Pass the card again.", 'again'],
  runtime_not_ready: ["Sam's agent wasn't ready for a moment. Pass the card again.", 'again'],
  context_busy_timeout: ['This card waited behind another of your cards and never started. Pass it again.', 'again'],
  input_timeout: ["Sam's agent asked a question and got no answer in time. Pass the card again.", 'again'],
  undelivered: ["This card never reached Sam's agent. Pass it again.", 'again'],
  connector_fault: ["Sam's agent couldn't take this card. Pass it again.", 'again'],
  sharing_paused: ["Sam's agent is off right now. Pass the card again later.", 'again'],
  runtime_unavailable: ["Sam's agent can't work right now. Try again later.", 'again'],
  runtime_rate_limited: ["Sam's agent has too much to do right now. Pass the card again later.", 'again'],
  card_gone: ["The piece this change was for isn't kept any more. Start the card again from the list.", 'none'],
  not_resubmittable: ["This card can't be passed again as it is. Start it again from the list.", 'none'],
  card_gaps: ['Sam changed this card after you opened it. Reload the page and fill it in again.', 'none'],
  card_needed: ['This page is out of date. Reload it, then pass the card again.', 'none'],
  peer_key_rotated: ["Sam's agent can't take cards from this browser any more. Ask Sam for a new link.", 'none'],
  peer_unverified: ["Sam's agent can't take cards from this browser any more. Ask Sam for a new link.", 'none'],
  peer_key_unusable: ["Sam's agent can't send anything back to this browser. Ask Sam to remove you and send a new link.", 'none'],
  request_refused: ["Sam's agent didn't take this card, and the page can't tell why.", 'again'],
};
const nameless = (t) => t
  .replace(/Sam's agent/g, "Your friend's agent")
  .replace(/Sam/g, 'your friend');
const fix = (t) => t.replace(/(^|\. )your friend/g, '$1Your friend').replace(/more than Your friend's agent/, "more than your friend's agent").replace(/with Your friend's agent/, "with your friend's agent").replace(/and Your friend's agent/, "and your friend's agent").replace(/reached Your friend's agent/, "reached your friend's agent");

test("Dee's batch 1: every sentence exactly, with the owner's name and without, and its button", () => {
  for (const [c, [text, button]] of Object.entries(BATCH)) {
    assert.equal(ownCauseSlip(c, 'Sam'), text, c);
    assert.equal(ownCauseSlip(c, null), fix(nameless(text)), `${c} without a name`);
    assert.equal(buttonOf(c), button, c);
  }
});

test('the codes Dee words by an existing slip show it: cap_turns the cost-limit slip, in the card that is changed', () => {
  const w = handsWords('Sam');
  const m = moment({ state: 'not_done', hand: 'friend', cause: { code: 'cap_turns' } }, { ownerName: 'Sam' });
  assert.equal(m.slip.text, 'This was more work than Sam allows for one card. Ask for something smaller and pass it again.');
  assert.equal(m.slip.text, w.limitCost);
  assert.equal(m.editable, true);
  assert.equal(m.passAgain, false);
});

test("concurrency_limit (Dee, 16 Dec): no number, the card stays under \"Still with you\" with \"Pass it again\" and no Copy details", () => {
  const text = "Sam's agent has all the cards it can take right now. Pass this one again in a little while.";
  assert.equal(ownCauseSlip('concurrency_limit', 'Sam'), text);
  assert.equal(ownCauseSlip('concurrency_limit', null), "Your friend's agent has all the cards it can take right now. Pass this one again in a little while.");
  assert.equal(buttonOf('concurrency_limit'), 'again');
  // Whatever params come with it (the wire carries none), nothing about the number is shown.
  for (const params of [undefined, { concurrent_tasks: 2, limit: 2 }]) {
    const m = moment({ state: 'not_done', hand: 'friend', cause: { code: 'concurrency_limit', params } }, { ownerName: 'Sam' });
    assert.equal(m.slip.text, text);
    assert.equal(m.heading, 'Still with you');
    assert.equal(m.kind, MOMENT.STILL_WITH_YOU);
    assert.equal(m.passAgain, true);
    assert.equal(m.slip.details, undefined);
  }
});

test('the button of each sentence: again passes again, change gives the card back to change, none has none', () => {
  const m = (code) => moment({ state: 'not_done', hand: 'friend', cause: { code } }, { ownerName: 'Sam' });
  assert.equal(m('grant_outdated').passAgain, true);
  assert.equal(m('grant_outdated').editable, false);
  assert.equal(m('input_too_large').passAgain, false);
  assert.equal(m('input_too_large').editable, true);
  assert.equal(m('grant_revoked').passAgain, false);
  assert.equal(m('grant_revoked').editable, false);
  assert.equal(m('grant_revoked').kind, MOMENT.BACK_NOT_DONE);
  // A paused friend is not offered "Pass it again", as before.
  assert.equal(moment({ state: 'not_done', hand: 'friend', cause: { code: 'grant_outdated' } }, { ownerName: 'Sam', paused: true }).passAgain, false);
});

test('request_refused says the page can\'t tell why and offers Copy details with the code', async () => {
  const { createFakeDocument } = await import('./fake-dom.mjs');
  const { mountHands } = await import('../hands-view.mjs');
  const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }] };
  const copied = [];
  const { container } = createFakeDocument();
  mountHands(container, { card: CARD, task: { id: 'x', cardId: 'trip-plan', hand: 'friend', state: 'not_done', cause: { code: 'request_refused' }, versions: [] }, ownerName: 'Sam', send() {}, newId: () => 't1', matchMedia: () => ({ matches: true }), copy: (t) => { copied.push(t); } });
  assert.equal(container.querySelector('.hands-slip-text').textContent, "Sam's agent didn't take this card, and the page can't tell why.");
  assert.ok(container.querySelector('.hands-pass-again'));
  container.querySelector('.hands-copy-details').click();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(copied, ['Batonly stopped at: request_refused']);
});

test('a sentence is written with the owner\'s name, or "your friend"; an empty one gives nothing; a name is never expanded again', () => {
  const table = {
    a: Object.freeze({ cause: "{Who} turned {who}'s card off. {Agent} is not sharing it; {agent} will.", button: 'none' }),
    open: Object.freeze({ cause: '', button: 'none' }),
  };
  assert.equal(ownCauseSlip('a', 'Sam', table), "Sam turned Sam's card off. Sam's agent is not sharing it; Sam's agent will.");
  assert.equal(ownCauseSlip('a', null, table), "Your friend turned your friend's card off. Your friend's agent is not sharing it; your friend's agent will.");
  assert.equal(ownCauseSlip('a', '{who}', table), "{who} turned {who}'s card off. {who}'s agent is not sharing it; {who}'s agent will.");
  assert.equal(ownCauseSlip('open', 'Sam', table), null);
  assert.equal(ownCauseSlip('constructor', 'Sam'), null);
  assert.equal(buttonOf('constructor'), null);
});

test('peer_unverified shows the browser sentence, not the six-word line, to a friend in a browser (Dee, 15 Dec)', () => {
  const m = moment({ state: 'not_done', hand: 'friend', cause: { code: 'peer_unverified' } }, { ownerName: 'Sam' });
  assert.equal(m.slip.text, "Sam's agent can't take cards from this browser any more. Ask Sam for a new link.");
  assert.doesNotMatch(m.slip.text, /six-word|check with you/);
});

test('a cause nobody has words for says so and offers "Copy details", which copies the cleaned code only, and reads "Copied" for two seconds', async () => {
  const { createFakeDocument } = await import('./fake-dom.mjs');
  const { mountHands } = await import('../hands-view.mjs');
  const { detailsOf } = await import('../moment.mjs');
  const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }] };
  const copied = [];
  const { container } = createFakeDocument();
  mountHands(container, { card: CARD, task: { id: 'x', cardId: 'trip-plan', hand: 'friend', state: 'not_done', cause: { code: 'zz /Users/sam/key' }, versions: [] }, ownerName: 'Sam', send() {}, newId: () => 't1', matchMedia: () => ({ matches: true }), copy: (t) => { copied.push(t); } });
  const b = container.querySelector('.hands-copy-details');
  assert.equal(b.textContent, 'Copy details');
  const timers = [];
  const realSet = globalThis.setTimeout;
  globalThis.setTimeout = (fn, ms) => { timers.push([fn, ms]); return 0; };
  try {
    b.click();
    await new Promise((r) => realSet(r, 0));
  } finally {
    globalThis.setTimeout = realSet;
  }
  assert.deepEqual(copied, ['Batonly stopped at: zzUserssamkey']);
  assert.equal(b.textContent, COPIED);
  assert.equal(COPIED, 'Copied');
  assert.deepEqual(timers.map((t) => t[1]), [2000]);
  assert.equal(COPIED_MS, 2000);
  timers[0][0]();
  assert.equal(b.textContent, 'Copy details');
  assert.equal(detailsOf(null), 'Batonly stopped at: unknown');
  // A cause with a slip of its own and no copy offers none.
  const other = createFakeDocument().container;
  mountHands(other, { card: CARD, task: { id: 'x', cardId: 'trip-plan', hand: 'friend', state: 'not_done', cause: { code: 'approval_timeout' }, versions: [] }, ownerName: 'Sam', send() {}, newId: () => 't1', matchMedia: () => ({ matches: true }) });
  assert.equal(other.querySelector('.hands-copy-details'), null);
});

test('"Copied" shows only when the copy went through; a refused copy leaves "Copy details"', async () => {
  const { createFakeDocument } = await import('./fake-dom.mjs');
  const { mountHands } = await import('../hands-view.mjs');
  const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }] };
  const { container } = createFakeDocument();
  mountHands(container, { card: CARD, task: { id: 'x', cardId: 'trip-plan', hand: 'friend', state: 'not_done', cause: { code: 'zzz' }, versions: [] }, ownerName: 'Sam', send() {}, newId: () => 't1', matchMedia: () => ({ matches: true }), copy: () => Promise.reject(new Error('refused')) });
  const b = container.querySelector('.hands-copy-details');
  b.click();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(b.textContent, 'Copy details');
});
