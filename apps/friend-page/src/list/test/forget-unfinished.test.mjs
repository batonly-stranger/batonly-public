// A Forget whose wipe did not finish, at the next page start (C39, #1440; Dee, 15 Dec): the sentence, "Finish
// removing", and in grey under it the other way out. After "Finish removing" works: C32's one sentence. The test pack
// C56 F19 checks the same words on a real browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startList } from '../page.mjs';
import { FORGET_CLEAR_SITE_DATA, OPEN_FORGET_TRY_AGAIN, OPEN_FORGET_UNFINISHED, OPEN_WORDS } from '../strings.mjs';
import { PAGE_RELAY, byClass, flush, hashOf, makeChannel, makeClock, makeStore, makeWin, one, payload, storeOpener } from './harness.mjs';

const UNFINISHED = "Your cards aren't fully gone from this browser yet. The removal was stopped before it finished.";
const FINISH = 'Finish removing';
const CLEAR = "If that doesn't work, clear this site's data in your browser's settings.";
const FORGOTTEN = 'Your cards are gone from this browser. You can close this page.';
const NOT_DONE = { forgotten: false, failed: ['indexeddb'] };

/** A page start whose `finishForget` answers, in turn, each of `answers` (the last one again after that). */
function setUp(answers) {
  const w = makeWin({ hash: hashOf(payload()) });
  const channel = makeChannel();
  const clock = makeClock();
  const openStore = storeOpener(makeStore({}), { exists: false });
  let calls = 0;
  let release = null; // when set, the next `finishForget` waits for it
  const finishForget = async () => {
    const a = answers[Math.min(calls, answers.length - 1)];
    calls++;
    if (release) await release;
    return a;
  };
  const start = () => startList({
    root: w.root, win: w.win, pageRelay: PAGE_RELAY, openChannel: channel.open, onOpen() {}, finishForget, openStore,
    now: clock.now, setTimer: clock.setTimer, clearTimer: clock.clearTimer,
  });
  return { ...w, channel, start, calls: () => calls, hold(p) { release = p; } };
}

const buttons = (root) => root.all().filter((n) => n.tagName?.toLowerCase() === 'button');

test('the words are Dee\'s, and none ships empty', () => {
  assert.equal(OPEN_FORGET_UNFINISHED, UNFINISHED);
  assert.equal(OPEN_FORGET_TRY_AGAIN, FINISH);
  assert.equal(FORGET_CLEAR_SITE_DATA, CLEAR);
  for (const s of [OPEN_FORGET_UNFINISHED, OPEN_FORGET_TRY_AGAIN, FORGET_CLEAR_SITE_DATA]) assert.notEqual(s.trim(), '');
  assert.deepEqual([...OPEN_WORDS], []);
});

test('the screen: the sentence, one button "Finish removing", the grey line under it; no list, nothing sent', async () => {
  const t = setUp([NOT_DONE]);
  const h = await t.start();
  assert.equal(h.status, 'forget_unfinished');
  const kids = t.root.children;
  assert.deepEqual(kids.map((n) => n.textContent), [UNFINISHED, FINISH, CLEAR]);
  assert.equal(kids[0].getAttribute('class'), 'page-sentence');
  assert.equal(kids[1].tagName.toLowerCase(), 'button');
  assert.equal(kids[1].getAttribute('type'), 'button');
  assert.equal(kids[2].getAttribute('class'), 'page-note', 'the small grey line');
  assert.equal(buttons(t.root).length, 1, 'one button, and no other way out than the grey line');
  assert.equal(t.doc.activeElement, kids[0], 'the focus is on the sentence, so it is read first');
  assert.equal(byClass(t.root, 'card-row-button').length, 0);
  assert.equal(byClass(t.root, 'forget-link').length, 0);
  assert.equal(t.channel.opened.length, 0, 'nothing is sent');
  assert.equal(t.win.location.hash, '', 'the link\'s secret leaves the address bar');
});

test('"Finish removing" works: "Your cards are gone from this browser. You can close this page."', async () => {
  const t = setUp([NOT_DONE, { forgotten: true, left: [] }]);
  await t.start();
  one(t.root, 'page-button').click();
  await flush();
  assert.equal(t.calls(), 2);
  assert.deepEqual(t.root.children.map((n) => n.textContent), [FORGOTTEN]);
  assert.equal(t.doc.activeElement, t.root.children[0]);
  assert.equal(t.channel.opened.length, 0, 'nothing is sent, and no list shows');
});

test('finished meanwhile by another tab (no mark left): the cards are gone, and the page says so', async () => {
  const t = setUp([NOT_DONE, null]);
  await t.start();
  one(t.root, 'page-button').click();
  await flush();
  assert.deepEqual(t.root.children.map((n) => n.textContent), [FORGOTTEN]);
  assert.equal(t.channel.opened.length, 0, 'a page start is not run again: no list, nothing sent');
});

test('"Finish removing" fails again: the same screen, the focus back on the button; it can be pressed again', async () => {
  const t = setUp([NOT_DONE, NOT_DONE, { forgotten: true, left: [] }]);
  await t.start();
  one(t.root, 'page-button').click();
  await flush();
  assert.deepEqual(t.root.children.map((n) => n.textContent), [UNFINISHED, FINISH, CLEAR]);
  assert.equal(t.doc.activeElement, one(t.root, 'page-button'));
  assert.equal(one(t.root, 'page-button').disabled, false);
  one(t.root, 'page-button').click();
  await flush();
  assert.deepEqual(t.root.children.map((n) => n.textContent), [FORGOTTEN]);
  assert.equal(t.calls(), 3);
});

test('while the removal runs the button is disabled and busy: a second press starts no second try', async () => {
  const t = setUp([NOT_DONE, { forgotten: true, left: [] }]);
  await t.start();
  let go;
  t.hold(new Promise((r) => { go = r; }));
  const b = one(t.root, 'page-button');
  b.click();
  b.click();
  await flush();
  assert.equal(b.disabled, true);
  assert.equal(b.getAttribute('aria-busy'), 'true');
  assert.equal(t.calls(), 2, 'one try, not two');
  go();
  await flush();
  assert.deepEqual(t.root.children.map((n) => n.textContent), [FORGOTTEN]);
});

test('another tab\'s Forget is cut short while the list shows: this screen, and "Finish removing" works from it', async () => {
  const w = makeWin({ hash: hashOf(payload()) });
  const channel = makeChannel();
  const clock = makeClock();
  const store = makeStore({});
  const answers = [null, NOT_DONE, { forgotten: true, left: [] }];
  let calls = 0;
  const h = await startList({
    root: w.root, win: w.win, pageRelay: PAGE_RELAY, openChannel: channel.open, onOpen() {},
    finishForget: async () => answers[calls++], openStore: storeOpener(store, { exists: false }),
    now: clock.now, setTimer: clock.setTimer, clearTimer: clock.clearTimer,
  });
  assert.equal(h.status, 'running');
  store.goneNow();
  await flush();
  assert.equal(channel.stopped, true, 'the list stops and sends nothing more');
  assert.deepEqual(w.root.children.map((n) => n.textContent), [UNFINISHED, FINISH, CLEAR]);
  one(w.root, 'page-button').click();
  await flush();
  assert.deepEqual(w.root.children.map((n) => n.textContent), [FORGOTTEN]);
  assert.equal(calls, 3);
});
