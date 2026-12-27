// A cut-off link (#1791; Dee, 16 Dec, Tess's batch 3 on a real iPhone): in a browser that already holds cards, the
// stored list stays, with "This link can't be opened. ... Your cards are still here." above it until the page is
// left. A fresh browser still gets the link's own ending, as before.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startList } from '../page.mjs';
import { createListState, screen } from '../list-model.mjs';
import { LIST_RECORD } from '../settings.mjs';
import { CARDS_MSG, OWNER_DEVICE, PAGE_RELAY, flush, hashOf, makeChannel, makeClock, makeStore, makeWin, one, payload, storeOpener } from './harness.mjs';

const LINE = "This link can't be opened. It is incomplete or too old. Ask your friend to send it again, or to copy a new one. Your cards are still here.";
const KEPT = { ownerDevice: OWNER_DEVICE, ownerName: 'Sam', relayUrl: 'wss://relay.batonly.ai/v1/ws', cards: CARDS_MSG.cards, somethingElse: true };
// A link that reads but fails its check (an expiry past the longest a link may live), for another owner.
const MALFORMED = hashOf(payload({ device_id: 'Zz9VrUQAQABSoFL7u3fE4uRoh1nd585rFQanIXZMFt4', expires_at: '2027-02-01T12:00:00Z' }));

function setUp(hash, records = {}) {
  const w = makeWin({ hash });
  const store = makeStore(records, []);
  const channel = makeChannel();
  const clock = makeClock();
  const opened = [];
  const start = () => startList({
    root: w.root, win: w.win, pageRelay: PAGE_RELAY,
    openChannel: (a) => { opened.push(a); return channel.open(a); },
    finishForget: async () => null,
    openStore: storeOpener(store, { exists: Object.keys(records).length > 0 }),
    now: clock.now, setTimer: clock.setTimer, clearTimer: clock.clearTimer,
  });
  return { ...w, store, channel, start, opened };
}

test('the model: the line over a kept list, the link\'s own ending first and Dee\'s sentence last', () => {
  const s = createListState({ kept: KEPT, ownerName: 'Sam', badLink: true });
  assert.equal(screen(s).badLinkLine, LINE);
  assert.equal(screen(createListState({ kept: KEPT, ownerName: 'Sam' })).badLinkLine, '');
  assert.equal(createListState({ badLink: true }).badLink, false, 'no kept list: no line (the ending shows instead)');
});

for (const [name, hash] of [['a link the page cannot read', '#garbage!'], ['a link that reads but fails its check', MALFORMED]]) {
  test(`${name}, in a browser that holds cards: the cards stay, with the line above them, until the page is left`, async () => {
    const t = setUp(hash, { [LIST_RECORD.kept]: KEPT });
    await t.start();
    await flush();
    assert.equal(one(t.root, 'bad-link-line')?.textContent, LINE);
    assert.ok(one(t.root, 'card-list'), 'the list is drawn');
    assert.equal(one(t.root, 'card-rows').children.length, CARDS_MSG.cards.length + 1); // and "Something else"
    // nothing of the link is kept, and the kept list is not changed by it
    assert.equal(t.store.data.get(LIST_RECORD.link), undefined);
    assert.deepEqual(t.store.data.get(LIST_RECORD.kept), KEPT);
    // the line is not kept: the next start, with no link, has none
    const again = setUp('', { [LIST_RECORD.kept]: KEPT });
    await again.start();
    await flush();
    assert.equal(one(again.root, 'bad-link-line')?.textContent ?? '', '');
  });

  test(`${name}, in a fresh browser: the link's own ending, as before`, async () => {
    const t = setUp(hash);
    await t.start();
    await flush();
    assert.equal(one(t.root, 'card-list'), null);
    assert.equal(one(t.root, 'bad-link-line'), null);
    assert.match(t.root.textContent, /This link can't be opened/);
    assert.equal(t.opened.length, 0, 'nothing is dialled');
  });
}
