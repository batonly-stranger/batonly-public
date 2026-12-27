// How a link or a friend's access ends, on the page (C39, #1440; Dee, 15 Dec): each state's own title and sentence,
// from what the owner's channel says (`refused {code}`), and what the page keeps and forgets then.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startList } from '../page.mjs';
import { LIST_RECORD } from '../settings.mjs';
import { CARDS_MSG, OWNER_DEVICE, PAGE_RELAY, byClass, flush, hashOf, makeChannel, makeClock, makeStore, makeWin, one, payload, storeOpener } from './harness.mjs';

const KEPT = { ownerDevice: OWNER_DEVICE, ownerName: 'Sam', relayUrl: 'wss://relay.batonly.ai/v1/ws', cards: CARDS_MSG.cards, somethingElse: true };

function setUp({ hash = hashOf(payload()), records = {} } = {}) {
  const w = makeWin({ hash });
  const store = makeStore(records);
  const channel = makeChannel();
  const clock = makeClock();
  const start = () => startList({
    root: w.root, win: w.win, pageRelay: PAGE_RELAY, openChannel: channel.open, onOpen() {}, onForget: async () => {},
    finishForget: async () => null, openStore: storeOpener(store, { exists: Object.keys(records).length > 0 }),
    now: clock.now, setTimer: clock.setTimer, clearTimer: clock.clearTimer,
  });
  return { ...w, store, channel, clock, start };
}

const screenOf = (root) => ({
  title: one(root, 'page-title')?.textContent ?? null,
  text: one(root, 'page-sentence')?.textContent ?? null,
  buttons: root.all().filter((n) => n.tagName?.toLowerCase() === 'button').length,
  rows: byClass(root, 'card-row-button').length,
});

test('opened without a link: "Open your friend\'s link", and nothing is sent', async () => {
  const t = setUp({ hash: '' });
  const h = await t.start();
  assert.equal(h.status, 'no_link');
  assert.deepEqual(screenOf(t.root), {
    title: "Open your friend's link",
    text: 'This page opens from the invite link a friend sent you. Open that link to get started.',
    buttons: 0,
    rows: 0,
  });
  assert.equal(one(t.root, 'page-title').tagName.toLowerCase(), 'h1', 'the title is the page\'s heading');
  assert.equal(t.channel.opened.length, 0);
});

test('a used link, or a browser that lost its key: one screen, to ask for a new link, with no button', async () => {
  for (const code of ['invite.link_used', 'invite.used_up']) {
    const t = setUp();
    const h = await t.start();
    assert.equal(t.store.data.has(LIST_RECORD.link), true, 'stored while it waits');
    t.channel.emit({ type: 'refused', code });
    await flush();
    assert.deepEqual(screenOf(t.root), { title: 'This link no longer works', text: 'Ask Sam for a new one.', buttons: 0, rows: 0 }, code);
    assert.equal(t.channel.stopped, true, `${code}: the page stops waiting`);
    assert.equal(t.store.data.has(LIST_RECORD.link), false, `${code}: a final refusal deletes the link's secret (N9)`);
    h.stop();
  }
});

test('each other ending while the page waits has its own title and sentence', async () => {
  const cases = [
    ['invite.link_expired', 'This link has run out', 'Ask Sam for a new one.'],
    ['invite.link_withdrawn', 'Sam took this link back', 'Ask Sam for a new one if you need it.'],
    ['invite.removed', "Sam's agent isn't lent to you any more", 'Ask Sam for a new link if you need it.'],
    ['invite.replaced', 'This link was opened on another device', null],
  ];
  for (const [code, title, text] of cases) {
    const t = setUp();
    await t.start();
    t.channel.emit({ type: 'refused', code });
    await flush();
    const s = screenOf(t.root);
    assert.equal(s.title, title, code);
    assert.equal(s.text, text, code);
    assert.equal(s.buttons, 0, `${code}: "Use it here" is C14's`);
    assert.equal(t.channel.stopped, true, code);
    // `replaced` keeps the link for "Use it here" (C14); the others are final (N9).
    assert.equal(t.store.data.has(LIST_RECORD.link), code === 'invite.replaced', code);
  }
});

test('the agent lent to someone else is not final: the link is kept, to ask again later (C17)', async () => {
  const t = setUp();
  await t.start();
  t.channel.emit({ type: 'refused', code: 'invite.agent_busy' });
  await flush();
  assert.match(screenOf(t.root).text, /^Sam's agent is lent to someone else right now\./);
  assert.equal(t.store.data.has(LIST_RECORD.link), true);
});

test('a friend who is in: a used-link answer changes nothing; removed ends the list and is kept for the next start', async () => {
  const t = setUp({ hash: '', records: { [LIST_RECORD.kept]: KEPT } });
  const h = await t.start();
  t.channel.emit(CARDS_MSG);
  t.channel.emit({ type: 'refused', code: 'invite.used_up' });
  await flush();
  assert.equal(screenOf(t.root).rows, 3, 'the list stays');
  t.channel.emit({ type: 'refused', code: 'invite.removed' });
  await flush();
  assert.deepEqual(screenOf(t.root), { title: "Sam's agent isn't lent to you any more", text: 'Ask Sam for a new link if you need it.', buttons: 0, rows: 0 });
  assert.equal(byClass(t.root, 'forget-link').length, 0);
  assert.equal(t.channel.stopped, true);
  const kept = t.store.data.get(LIST_RECORD.kept);
  assert.equal(kept.ended, 'invite.removed');
  assert.deepEqual(kept.cards, [], 'the old list is not kept');
  h.stop();

  // The next start, with no link: the same screen, and nothing is sent.
  const again = setUp({ hash: '', records: Object.fromEntries(t.store.data) });
  const h2 = await again.start();
  assert.equal(h2.status, 'ended');
  assert.equal(screenOf(again.root).title, "Sam's agent isn't lent to you any more");
  assert.equal(again.channel.opened.length, 0);
});

test('removed, then a new link from the same owner: a new join, not a friend coming back', async () => {
  const records = { [LIST_RECORD.kept]: { ...KEPT, cards: [], somethingElse: false, ended: 'invite.removed' } };
  const t = setUp({ hash: hashOf(payload({ secret: 'bmV3LXNlY3JldC1uZXctc2VjcmV0LW5ldy1zZWNyZXQ' })), records });
  const h = await t.start();
  assert.equal(h.status, 'running');
  assert.equal(t.channel.opened.length, 1);
  assert.notEqual(t.channel.opened[0].link, null, 'the new link is used to get in');
  assert.equal(t.store.data.get(LIST_RECORD.link).secret, 'bmV3LXNlY3JldC1uZXctc2VjcmV0LW5ldy1zZWNyZXQ');
  assert.equal(screenOf(t.root).title, null, 'the old ending is not shown');
  h.stop();
});

test('a friend who is in, pushed out by a second device: its screen, kept, and the link stays for "Use it here"', async () => {
  const t = setUp({ hash: '', records: { [LIST_RECORD.kept]: KEPT, [LIST_RECORD.link]: { ...payload(), expiresMs: Date.parse(payload().expires_at), wire_name: 'Sam' } } });
  await t.start();
  t.channel.emit(CARDS_MSG);
  t.channel.emit({ type: 'refused', code: 'invite.replaced' });
  await flush();
  assert.equal(screenOf(t.root).title, 'This link was opened on another device');
  assert.equal(t.store.data.get(LIST_RECORD.kept).ended, 'invite.replaced');
  assert.equal(t.store.data.has(LIST_RECORD.link), true);
});

test('a code the page has no screen for changes nothing', async () => {
  const t = setUp();
  const h = await t.start();
  t.channel.emit({ type: 'refused', code: 'invite.not_admitted' });
  t.channel.emit({ type: 'refused', code: 42 });
  await flush();
  assert.equal(t.channel.stopped, false);
  assert.equal(screenOf(t.root).title, null);
  h.stop();
});

test('removed, a new link opened while the owner is off, then a reload: it waits on the new link, not the old ending', async () => {
  const records = { [LIST_RECORD.kept]: { ...KEPT, cards: [], somethingElse: false, ended: 'invite.removed' } };
  const t = setUp({ hash: hashOf(payload()), records });
  const h = await t.start();
  assert.equal(t.store.data.has(LIST_RECORD.kept), false, 'the old ending goes when a new link is stored');
  h.stop();
  const reload = setUp({ hash: '', records: Object.fromEntries(t.store.data) });
  const h2 = await reload.start();
  assert.equal(h2.status, 'running');
  assert.notEqual(reload.channel.opened[0].link, null, 'the stored link is what it waits on');
  h2.stop();
});

test('pushed out while still waiting to get in: kept, so a reload shows it again and asks nothing by itself', async () => {
  const t = setUp();
  await t.start();
  t.channel.emit({ type: 'refused', code: 'invite.replaced' });
  await flush();
  assert.equal(t.store.data.get(LIST_RECORD.kept)?.ended, 'invite.replaced');
  assert.equal(t.store.data.has(LIST_RECORD.link), true, 'the link stays for "Use it here" (C14)');
  const reload = setUp({ hash: '', records: Object.fromEntries(t.store.data) });
  assert.equal((await reload.start()).status, 'ended');
  assert.equal(screenOf(reload.root).title, 'This link was opened on another device');
  assert.equal(reload.channel.opened.length, 0, 'no request is made again without the friend\'s tap');
});

test('an ending while the list shows moves the focus to its title', async () => {
  const t = setUp({ hash: '', records: { [LIST_RECORD.kept]: KEPT } });
  await t.start();
  t.channel.emit(CARDS_MSG);
  byClass(t.root, 'card-row-button')[0].focus();
  t.channel.emit({ type: 'refused', code: 'invite.removed' });
  await flush();
  assert.equal(t.doc.activeElement, one(t.root, 'page-title'));
});
