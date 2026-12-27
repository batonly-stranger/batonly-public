// The friend paused after a six-word check (C36, #1437; Dee, 13 Dec): one line at the top of the list, from the
// owner's presence, kept across a reload from the last result the page saw; when a new check matches, it goes.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startList } from '../page.mjs';
import { createListState, screen, step } from '../list-model.mjs';
import { LIST_RECORD } from '../settings.mjs';
import { CARDS_MSG, ON, OWNER_DEVICE, PAGE_RELAY, flush, hashOf, makeChannel, makeClock, makeStore, makeWin, one, payload, storeOpener } from './harness.mjs';

const PAUSED_SAM = "The six-word check did not pass, so your cards can't go. Ask Sam to check with you again.";
const PAUSED_NONE = "The six-word check did not pass, so your cards can't go. Ask your friend to check with you again.";
const PAUSED = { ...ON, paused: true };

test('the model: the line while paused, gone when a check matches; with no name "your friend"', () => {
  let s = step(createListState({ ownerName: 'Sam' }), CARDS_MSG);
  s = step(s, PAUSED);
  assert.equal(screen(s).pausedLine, PAUSED_SAM);
  s = step(s, ON);
  assert.equal(screen(s).pausedLine, '');
  let n = step(createListState(), { ...CARDS_MSG, ownerName: null });
  n = step(n, { ...PAUSED, ownerName: null });
  assert.equal(screen(n).pausedLine, PAUSED_NONE);
  // a presence without the field leaves it as it was
  const kept = createListState({ kept: { cards: CARDS_MSG.cards, somethingElse: false, paused: true }, ownerName: 'Sam' });
  assert.equal(screen(step(kept, { type: 'presence', reachable: true, sharingOn: true })).pausedLine, PAUSED_SAM);
});

function setUp(records = {}) {
  const w = makeWin({ hash: Object.keys(records).length ? '' : hashOf(payload()) });
  const store = makeStore(records, []);
  const channel = makeChannel();
  const clock = makeClock();
  const start = () => startList({
    root: w.root,
    win: w.win,
    pageRelay: PAGE_RELAY,
    openChannel: (a) => channel.open(a),
    finishForget: async () => null,
    openStore: storeOpener(store, { exists: Object.keys(records).length > 0 }),
    now: clock.now,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
  });
  return { ...w, store, channel, start };
}

test('the page: one line at the top of the list, kept with the list, shown again after a reload, gone on a match', async () => {
  const t = setUp();
  await t.start();
  t.channel.emit(CARDS_MSG);
  t.channel.emit(PAUSED);
  await flush();
  const line = one(t.root, 'paused-line');
  assert.equal(line.textContent, PAUSED_SAM);
  assert.equal(line.getAttribute('aria-live'), 'polite');
  // it is the first thing of the list
  assert.equal(one(t.root, 'card-list').children[0], line);
  assert.equal(t.store.data.get(LIST_RECORD.kept).paused, true);

  // a reload: the line from the kept result, before anything comes back
  const again = setUp({ [LIST_RECORD.kept]: t.store.data.get(LIST_RECORD.kept) });
  await again.start();
  assert.equal(one(again.root, 'paused-line').textContent, PAUSED_SAM);
  // a new check matched: the line goes, and nothing is said in its place
  again.channel.emit(ON);
  await flush();
  assert.equal(one(again.root, 'paused-line').textContent, '');
  assert.equal(again.store.data.get(LIST_RECORD.kept).paused, false);
  assert.equal(again.store.data.get(LIST_RECORD.kept).ownerDevice, OWNER_DEVICE);
});
