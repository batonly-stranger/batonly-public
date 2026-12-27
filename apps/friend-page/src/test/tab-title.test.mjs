// The tab's title when a card is back (tab-title.mjs, C43, #1444).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { OPEN_TAB_TITLE, OPEN_WORDS, createTabTitle } from '../tab-title.mjs';

const TITLE = 'A card is back'; // a test's own stand-in, not Dee's words

function docOf(visible) {
  const listeners = new Set();
  return {
    title: 'Batonly',
    visibilityState: visible ? 'visible' : 'hidden',
    addEventListener: (t, f) => { if (t === 'visibilitychange') listeners.add(f); },
    removeEventListener: (t, f) => { if (t === 'visibilitychange') listeners.delete(f); },
    look() { this.visibilityState = 'visible'; for (const f of [...listeners]) f({}); },
    away() { this.visibilityState = 'hidden'; },
    count: () => listeners.size,
  };
}
const task = (state, id = 't1') => ({ type: 'task', task: { id, cardId: 'c', state } });

test('words: Dee\'s title, 15 Dec', () => {
  assert.deepEqual([...OPEN_WORDS], []);
  assert.equal(OPEN_TAB_TITLE, 'Back with you · Batonly');
});

test('the real words are the default, the same for every way a card comes back', () => {
  for (const back of ['done', 'question', 'not_done']) {
    const d = docOf(false);
    const t = createTabTitle(d);
    t.hear(task('working'));
    t.hear(task(back));
    assert.equal(d.title, 'Back with you · Batonly');
  }
});

test('with no words the title is left alone', () => {
  const d = docOf(false);
  const t = createTabTitle(d, { title: '' });
  t.hear(task('working'));
  t.hear(task('done'));
  assert.equal(d.title, 'Batonly');
});

test('a card that comes back while the tab is hidden shows the title; looking at the tab puts it back', () => {
  for (const back of ['done', 'question', 'not_done']) {
    for (const away of ['working', 'awaiting_owner']) {
      const d = docOf(false);
      const t = createTabTitle(d, { title: TITLE });
      t.hear(task(away));
      assert.equal(d.title, 'Batonly');
      t.hear(task(back));
      assert.equal(d.title, TITLE, `${away} -> ${back}`);
      d.look();
      assert.equal(d.title, 'Batonly');
    }
  }
});

test('a visible tab keeps its own title', () => {
  const d = docOf(true);
  const t = createTabTitle(d, { title: TITLE });
  t.hear(task('working'));
  t.hear(task('done'));
  assert.equal(d.title, 'Batonly');
});

test('a reload\'s answer is not news; a card still with the friend or still away is not back', () => {
  const d = docOf(false);
  const t = createTabTitle(d, { title: TITLE });
  t.hear({ type: 'tasks', tasks: [{ id: 't1', state: 'done' }, { id: 't2', state: 'working' }] });
  assert.equal(d.title, 'Batonly');
  t.hear(task('waiting', 't3'));
  t.hear(task('working', 't2'));
  t.hear(task('taken_back', 't2'));
  t.hear(task('done', 't1')); // done to done
  t.hear({ type: 'presence' });
  t.hear(null);
  assert.equal(d.title, 'Batonly');
  t.hear({ type: 'tasks', tasks: [{ id: 't2', state: 'working' }] });
  t.hear(task('done', 't2'));
  assert.equal(d.title, TITLE);
});

test('a second card back keeps the first title to restore, and stopping restores it and lets go of the tab', () => {
  const d = docOf(false);
  const t = createTabTitle(d, { title: TITLE });
  t.hear(task('working', 'a'));
  t.hear(task('working', 'b'));
  t.hear(task('done', 'a'));
  t.hear(task('done', 'b'));
  assert.equal(d.title, TITLE);
  t.stop();
  assert.equal(d.title, 'Batonly');
  assert.equal(d.count(), 0);
});

test('the title code asks for nothing and sends nothing', () => {
  const src = readFileSync(fileURLToPath(new URL('../tab-title.mjs', import.meta.url)), 'utf8').replace(/\/\/.*$/gm, '');
  assert.doesNotMatch(src, /Notification|serviceWorker|PushManager|fetch\s*\(|sendBeacon|WebSocket|Audio|innerHTML|localStorage/);
});
