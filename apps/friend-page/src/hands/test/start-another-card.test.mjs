// "Start another card" (C53 follow-up; Dee, 21 Dec): one secondary button on a card that has ended, never while a card
// waits, never naming the owner; it opens the same empty composer as the first card; the next pass is a new card row.
import assert from 'node:assert/strict';
import test from 'node:test';

import { startList } from '../../list/page.mjs';
import { CARDS_MSG, ON, PAGE_RELAY, byClass, flush, hashOf, makeChannel, makeClock, makeStore, makeWin, payload, storeOpener } from '../../list/test/harness.mjs';
import { startPage } from '../../shell.mjs';
import { mineRows, createListState, step } from '../../list/list-model.mjs';
import { handsWords } from '../strings.mjs';
import { hasEnded, moment } from '../moment.mjs';
import { mountHands } from '../hands-view.mjs';
import { createTaskBook } from '../../task-book.mjs';
import { createFakeDocument } from './fake-dom.mjs';
import { TERMS_DATE } from '../terms-agree.mjs';

const CARD = { id: 'trip-plan', title: 'Plan a trip', sentence: [{ text: 'Plan a ' }, { gap: 'length', options: ['weekend'], value: 'weekend' }, { text: ' trip.' }] };
const task = (state, extra = {}) => ({ id: 't1', cardId: CARD.id, hand: 'friend', state, reason: null, cause: null, question: null, versions: [], ...extra });

function table(t, { ownerName = 'Sam', canStartAnother = () => true } = {}) {
  const { container } = createFakeDocument();
  const pressed = [];
  const h = mountHands(container, { card: CARD, task: t, ownerName, send: () => {}, newId: () => 'n1', matchMedia: () => ({ matches: true }), onStartAnother: () => pressed.push(1), canStartAnother });
  return { container, h, pressed, btn: () => container.querySelector('.hands-start-another') };
}

test('the button is on a done card, a declined card and a card that did not finish', () => {
  for (const t of [task('done'), task('not_done', { cause: { code: 'declined' } }), task('not_done', { cause: { code: 'agent_stopped' } }), task('not_done', { cause: { code: 'agent_failed' } })]) {
    const s = table(t);
    assert.equal(s.btn()?.textContent, 'Start another card', JSON.stringify(t.cause));
    assert.equal(moment(t).startAnother, true);
  }
});

test('the button is not on a card still waiting, a question, a card not passed or one on its way', () => {
  for (const t of [task('working', { hand: 'agent' }), task('awaiting_owner', { hand: 'owner' }), task('waiting'), task('question', { question: 'Which?' }), task('taken_back'), null]) {
    const s = table(t);
    assert.equal(s.btn(), null, String(t?.state));
  }
});

test('the button never names the owner, with a name or without', () => {
  for (const name of ['Sam', null]) {
    const s = table(task('done'), { ownerName: name });
    assert.equal(s.btn().textContent, 'Start another card');
    assert.equal(handsWords(name).startAnother, 'Start another card');
  }
});

test('pressing it asks for the empty composer once; it is off while another card waits', () => {
  const s = table(task('done'));
  s.btn().click();
  assert.equal(s.pressed.length, 1);
  assert.equal(table(task('done'), { canStartAnother: () => false }).btn(), null);
});

// The composer: the table of a fresh card, as the page opens it for "Start another card".
const SOMETHING_ELSE = { id: 'something-else', title: 'Something else' };
function composer(ownerName) {
  const { container, win } = createFakeDocument();
  const sent = [];
  const h = mountHands(container, { card: SOMETHING_ELSE, task: null, ownerName, composer: true, send: (m) => sent.push(m), newId: () => 'new-task', matchMedia: () => ({ matches: true }) });
  return { container, win, h, sent, q: (sel) => container.querySelector(sel) };
}

test('the composer has the heading "What can it do for you?", the Something else box and "Pass to Sam\'s agent"', () => {
  const s = composer('Sam');
  assert.equal(s.q('.hands-heading').textContent, 'What can it do for you?');
  assert.equal(s.q('.hands-heading').hidden, false);
  assert.ok(s.q('textarea'), 'the Something else box');
  assert.equal(s.q('.pass').textContent, "Pass to Sam's agent");
  assert.equal(s.q('.hands-start-another'), null);
});

test('with no name: "Pass to your friend\'s agent"; after the pass "Your friend\'s agent has it"', async () => {
  const s = composer(null);
  assert.equal(s.q('.pass').textContent, "Pass to your friend's agent");
  const box = s.q('textarea');
  box.value = 'Another thing';
  box.fire('input');
  s.q('.pass').click();
  await new Promise((r) => setTimeout(r, 0));
  const pass = s.sent.find((m) => m.type === 'pass_card');
  assert.deepEqual([pass.cardId, pass.id, pass.text], ['something-else', 'new-task', 'Another thing']);
  s.h.receive({ type: 'task', task: { id: 'new-task', cardId: 'something-else', hand: 'agent', state: 'working' } });
  assert.equal(s.q('.hands-heading').textContent, "Your friend's agent has it");
  assert.equal(s.q('.hands-start-another'), null, 'no second card while one waits');
});

// The page (shell.mjs) with the table stood in: what it opens when the button is pressed.
function page() {
  const w = makeWin({ hash: hashOf(payload()) });
  const store = makeStore();
  const channel = makeChannel();
  const clock = makeClock();
  const tables = [];
  const start = () => startPage({
    root: w.root, win: w.win, pageRelay: PAGE_RELAY, loadCore: async () => ({}), kind: 'mac', connect: () => ({}),
    openStore: storeOpener(store), now: clock.now, newId: () => 'id-1',
    channels: () => (args) => ({ ...channel.open(args), forget: async () => {} }),
    list: (a) => startList({ ...a, setTimer: clock.setTimer, clearTimer: clock.clearTimer, finishForget: async () => null }),
    table: (root, args) => {
      const view = { destroyed: false, updates: [] };
      tables.push({ args, view });
      view.refreshed = 0;
      return { receive: () => {}, update: (t) => view.updates.push(t), destroy: () => { view.destroyed = true; }, task: () => args.task, refresh: () => { view.refreshed += 1; } };
    },
  });
  return { w, channel, tables, start };
}

test('on the page: the button opens the empty Something else composer with no task, and the old card stays a row of its own', async () => {
  const s = page();
  const p = await s.start();
  await flush();
  s.channel.emit(ON);
  s.channel.emit({ ...CARDS_MSG, somethingElse: true });
  const done = { id: 't1', cardId: 'something-else', hand: 'friend', state: 'done', versions: [], since: new Date().toISOString() };
  s.channel.emit({ type: 'tasks', tasks: [done] });
  await flush();
  await flush();
  // One card is in the friend's hand, so the page opens on it by itself (shell.mjs openOnOne): no row is pressed.
  assert.equal(s.tables.length, 1);
  const first = s.tables[0];
  assert.deepEqual(first.args.task, done);
  assert.equal(first.args.canStartAnother(), true);
  first.args.onStartAnother();
  await flush();
  const second = s.tables[1];
  assert.equal(first.view.destroyed, true);
  assert.equal(second.args.card.id, 'something-else');
  assert.equal(second.args.card.title, 'Something else');
  assert.equal(second.args.task, null);
  assert.equal(second.args.composer, true);
  // The new card's task arrives: the page's list then has two rows, the piece kept.
  const next = { id: 'id-1', cardId: 'something-else', hand: 'agent', state: 'working', versions: [], since: new Date().toISOString() };
  s.channel.emit({ type: 'task', task: next });
  assert.equal(second.args.canStartAnother(), false, 'one card in flight at a time');
  let st = step(createListState({ ownerName: 'Sam' }), { type: 'cards', ...CARDS_MSG, somethingElse: true });
  st = step(st, { type: 'task', task: done });
  st = step(st, { type: 'task', task: next });
  assert.deepEqual(mineRows(st, { now: Date.now() }).map((r) => r.id).sort(), ['id-1', 't1']);
  // A reload's answer in any order: the card that waits still blocks a second one.
  s.channel.emit({ type: 'tasks', tasks: [next, done] });
  assert.equal(second.args.canStartAnother(), false);
  // A reload's answer does not put the old card's task on the new table.
  s.channel.emit({ type: 'tasks', tasks: [done, next] });
  assert.deepEqual(second.view.updates, []);
  p.stop();
});

test('on the page: while another card waits a finished card offers no second card', async () => {
  const s = page();
  const p = await s.start();
  await flush();
  s.channel.emit(ON);
  s.channel.emit({ ...CARDS_MSG, somethingElse: true });
  const now = new Date().toISOString();
  s.channel.emit({ type: 'tasks', tasks: [
    { id: 't1', cardId: 'something-else', hand: 'friend', state: 'not_done', cause: { code: 'declined' }, versions: [], since: now },
    { id: 't2', cardId: CARDS_MSG.cards[0].id, hand: 'agent', state: 'working', versions: [], since: now },
  ] });
  await flush();
  await flush();
  // One card is in the friend's hand, so the page opens on it by itself (shell.mjs openOnOne): no row is pressed.
  assert.equal(s.tables.length, 1);
  assert.equal(s.tables[0].args.canStartAnother(), false);
  p.stop();
});

const stamp = (n) => new Date(Date.UTC(2026, 11, 21, 10, n)).toISOString();

test('a declined pass the owner refused is an ended card too: the button is there with no task', () => {
  assert.equal(moment(null, { refused: { code: 'declined' } }).startAnother, true);
  assert.equal(moment(null, { refused: { code: 'unknown_card' } }).startAnother, false);
  assert.equal(moment(null).startAnother, false);
});

test('the button appears when another card\'s wait ends, and goes when one goes out, with refresh()', () => {
  let free = false;
  const s = table(task('done'), { canStartAnother: () => free });
  assert.equal(s.btn(), null);
  free = true;
  s.h.refresh();
  assert.ok(s.btn());
  free = false;
  s.h.refresh();
  assert.equal(s.btn(), null);
});

test('the composer heading is "What can it do for you?" again after Take it back', () => {
  const s = composer('Sam');
  s.h.receive({ type: 'task', task: { id: 'x', cardId: 'something-else', hand: 'agent', state: 'working' } });
  s.h.update({ id: 'new-task', cardId: 'something-else', hand: 'agent', state: 'working' });
  s.h.update({ id: 'new-task', cardId: 'something-else', hand: 'friend', state: 'taken_back' });
  assert.equal(s.q('.hands-heading').textContent, 'What can it do for you?');
});

test('the task book: the newest task of a card by distinct times, whatever order; in flight blocks a second card', () => {
  const mk = (id, state, n) => ({ id, cardId: 'something-else', state, since: stamp(n) });
  for (const order of [[mk('a', 'done', 1), mk('b', 'working', 2)], [mk('b', 'working', 2), mk('a', 'done', 1)]]) {
    const b = createTaskBook();
    order.forEach((t) => b.remember(t));
    assert.equal(b.latestOf('something-else').id, 'b');
    assert.equal(b.task('a').state, 'done');
    assert.equal(b.canStartAnother(), false);
  }
  const b = createTaskBook();
  b.remember(mk('a', 'done', 1));
  b.remember(mk('b', 'working', 2));
  b.remember(mk('b', 'done', 2));
  assert.equal(b.canStartAnother(), true);
});

async function pageWith(tasks) {
  const s = page();
  const p = await s.start();
  await flush();
  s.channel.emit(ON);
  s.channel.emit({ ...CARDS_MSG, somethingElse: true });
  s.channel.emit({ type: 'tasks', tasks });
  await flush();
  return { ...s, p };
}
const se = (id, state, n, hand = 'friend') => ({ id, cardId: 'something-else', hand, state, versions: [], since: stamp(n) });

test('on the page: with two pieces and a newer card in flight, each row opens its own task (the rows are really pressed)', async () => {
  const now = Date.now();
  const ago = (ms) => new Date(now - ms).toISOString();
  // Two cards in the friend's hand: the page does not open on one by itself, so the rows are pressed here.
  const s = await pageWith([
    { ...se('t0', 'done', 1), since: ago(3 * 3600e3) },
    { ...se('t1', 'done', 2), since: ago(2 * 3600e3) },
    { ...se('t3', 'working', 3, 'agent'), since: ago(60e3) },
  ]);
  assert.equal(s.tables.length, 0);
  const rows = () => byClass(s.w.root, 'mine-row-button');
  assert.equal(rows().length, 3);
  rows()[2].click(); // the oldest
  await flush();
  assert.equal(s.tables.length, 1);
  assert.equal(s.tables[0].args.task.id, 't0');
  s.tables[0].args.onBack();
  rows()[1].click();
  await flush();
  assert.equal(s.tables[1].args.task.id, 't1');
  s.p.stop();
});

test('on the page: a reload opens the one card in the friend\'s hand with its own task while a newer one is in flight', async () => {
  const now = Date.now();
  const s = await pageWith([{ ...se('t1', 'done', 1), since: new Date(now - 3 * 3600e3).toISOString() }, { ...se('t2', 'working', 2, 'agent'), since: new Date(now - 60e3).toISOString() }]);
  assert.equal(s.tables.length, 1);
  assert.equal(s.tables[0].args.task.id, 't1');
  s.p.stop();
});

test('on the page: the press is checked again, two quick presses open one composer, the draft is empty, a task message refreshes the table', async () => {
  const s = await pageWith([se('t1', 'done', 1)]);
  await flush();
  // One card is in the friend's hand, so the page opens on it by itself (shell.mjs openOnOne): no row is pressed.
  assert.equal(s.tables.length, 1);
  const first = s.tables[0];
  first.args.drafts.get({ id: 'something-else' }).text = 'old words';
  // another card goes out before the press: nothing opens
  s.channel.emit({ type: 'task', task: se('t2', 'working', 2, 'agent') });
  await flush(); // the table is refreshed once the list has taken the message
  assert.equal(first.view.refreshed >= 1, true);
  first.args.onStartAnother();
  await flush();
  assert.equal(s.tables.length, 1);
  assert.equal(first.view.destroyed, false);
  // it ends: the press works, twice quickly opens one
  s.channel.emit({ type: 'task', task: se('t2', 'done', 3) });
  first.args.onStartAnother();
  first.args.onStartAnother();
  await flush();
  assert.equal(s.tables.length, 2);
  assert.equal(s.tables[1].args.drafts.get({ id: 'something-else' }).text, '');
  s.p.stop();
});

test('a retry refused with a code other than declined keeps the button on the ended card', () => {
  const { container } = createFakeDocument();
  const sent = [];
  let n = 0;
  const h = mountHands(container, { card: CARD, task: null, ownerName: 'Sam', agreed: TERMS_DATE, send: (m) => sent.push(m), newId: () => `p${++n}`, matchMedia: () => ({ matches: true }), onStartAnother: () => {}, canStartAnother: () => true });
  const btn = () => container.querySelector('.hands-start-another');
  container.querySelector('.pass').click();
  h.receive({ type: 'task', task: { id: 'p1', cardId: CARD.id, hand: 'friend', state: 'not_done', cause: { code: 'agent_failed' } } });
  assert.ok(btn(), 'the card ended');
  container.querySelector('.hands-pass-again').click();
  assert.equal(sent.at(-1).id, 'p2');
  assert.equal(btn(), null, 'while the retry is on its way');
  h.receive({ type: 'error', replyTo: 'p2', code: 'send_failed' });
  assert.equal(btn()?.textContent, 'Start another card');
  // the card is the friend's again: passed with its own button, it goes and waits, so no button
  container.querySelector('.pass').click();
  assert.equal(sent.at(-1).id, 'p3');
  h.receive({ type: 'task', task: { id: sent.at(-1).id, cardId: CARD.id, hand: 'agent', state: 'working' } });
  assert.equal(btn(), null);
});

test('a refused first pass of a fresh composer has no button', () => {
  const s = composer('Sam');
  const box = s.q('textarea');
  box.value = 'x';
  box.fire('input');
  s.q('.pass').click();
  s.h.receive({ type: 'error', replyTo: 'new-task', code: 'send_failed' });
  assert.equal(s.q('.hands-start-another'), null);
});

test('a retry refused with concurrency_limit is "Still with you" and has no button; endedBefore follows the same rule', () => {
  const { container } = createFakeDocument();
  let n = 0;
  const h = mountHands(container, { card: CARD, task: null, ownerName: 'Sam', agreed: TERMS_DATE, send: () => {}, newId: () => `q${++n}`, matchMedia: () => ({ matches: true }), onStartAnother: () => {}, canStartAnother: () => true });
  container.querySelector('.pass').click();
  h.receive({ type: 'task', task: { id: 'q1', cardId: CARD.id, hand: 'friend', state: 'not_done', cause: { code: 'agent_failed' } } });
  assert.ok(container.querySelector('.hands-start-another'));
  container.querySelector('.hands-pass-again').click();
  h.receive({ type: 'error', replyTo: 'q2', code: 'concurrency_limit' });
  assert.equal(container.querySelector('.hands-heading').textContent, 'Still with you');
  assert.equal(container.querySelector('.hands-start-another'), null);
  assert.equal(hasEnded({ state: 'not_done', cause: { code: 'concurrency_limit' } }), false);
  assert.equal(hasEnded({ state: 'not_done', cause: { code: 'declined' } }), true);
  assert.equal(hasEnded({ state: 'done' }), true);
  assert.equal(hasEnded({ state: 'working' }), false);
});
