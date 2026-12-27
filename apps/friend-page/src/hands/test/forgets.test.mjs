// The Safari line (C39, #1440): on Safari only, after the first piece, once, with no button, and never again. Dee's
// words (phase2d-note-part1.md, "Safari on iPhone deletes a site's data after 7 days").
import test from 'node:test';
import assert from 'node:assert/strict';
import { createFakeDocument } from './fake-dom.mjs';
import { mountHands } from '../hands-view.mjs';
import { FORGETS_RECORD, isSafari, readForgetsTold, recordForgetsTold } from '../forgets.mjs';
import { forgetsLine } from '../strings.mjs';

const UA = {
  iphoneSafari: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1',
  ipadSafari: 'Mozilla/5.0 (iPad; CPU OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1',
  macSafari: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15',
  chromeIos: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1',
  firefoxIos: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/133.0 Mobile/15E148 Safari/605.1.15',
  edgeIos: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 EdgiOS/131.2903.68 Mobile/15E148 Safari/605.1.15',
  ddgIos: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 DuckDuckGo/7 Safari/605.1.15',
  ddgNow: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1 Ddg/18.2',
  operaIos: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1 OPiOS/16.0.15.124050',
  operaTouchIos: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 OPT/5.3.2 Safari/605.1.15',
  operaMac: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/116.0.0.0',
  googleApp: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) GSA/350.0.698511295 Mobile/15E148 Safari/604.1',
  yandexIos: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 YaBrowser/24.12.0.2004.10 Mobile/15E148 Safari/604.1',
  samsung: 'Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/27.0 Chrome/125.0.0.0 Mobile Safari/537.36',
  chromiumLinux: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chromium/131.0.0.0 Safari/537.36',
  inApp: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 360.0',
  chromeMac: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  edgeWin: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
  android: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
  firefoxWin: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
};

test('Safari itself, on iPhone, iPad or Mac; no other browser, and no in-app view', () => {
  for (const k of ['iphoneSafari', 'ipadSafari', 'macSafari']) assert.equal(isSafari({ userAgent: UA[k] }), true, k);
  for (const k of ['chromeIos', 'firefoxIos', 'edgeIos', 'ddgIos', 'ddgNow', 'operaIos', 'operaTouchIos', 'operaMac', 'googleApp', 'yandexIos', 'samsung', 'chromiumLinux', 'inApp', 'chromeMac', 'edgeWin', 'android', 'firefoxWin']) {
    assert.equal(isSafari({ userAgent: UA[k] }), false, k);
  }
  assert.equal(isSafari({}), false);
});

test('Dee\'s words, with the owner\'s name or "your friend"', () => {
  assert.equal(forgetsLine('Sam'), 'Safari clears this page if you don\'t open it for a week. Then you\'d need a new link from Sam. "Save" keeps a piece on this device.');
  assert.equal(forgetsLine(null), 'Safari clears this page if you don\'t open it for a week. Then you\'d need a new link from your friend. "Save" keeps a piece on this device.');
});

test('"once" is kept in the store; a store that cannot be read counts as told', async () => {
  const kept = new Map();
  const store = { get: async (n) => kept.get(n), put: async (r) => { for (const [k, v] of Object.entries(r)) kept.set(k, v); } };
  assert.equal(await readForgetsTold(store), false);
  assert.equal(await recordForgetsTold(store), true);
  assert.deepEqual(kept.get(FORGETS_RECORD), { told: true });
  assert.equal(await readForgetsTold(store), true);
  assert.equal(await readForgetsTold(null), true);
  assert.equal(await readForgetsTold({ get: async () => { throw new Error('x'); } }), true);
  assert.equal(await recordForgetsTold({ put: async () => { throw new Error('x'); } }), false);
});

const CARD = { id: 'trip-plan', title: 'Plan a trip', pieceTitle: 'Your trip plan', sentence: [{ text: 'Plan a trip.' }] };
const piece = (id) => ({ id, cardId: 'trip-plan', hand: 'friend', state: 'done', reason: null, cause: null, question: null, versions: [{ n: 1, title: 'Your trip plan', text: 'Day 1.', tookSeconds: 180 }] });

function table({ task = null, tellForgets = true, ownerName = 'Sam' } = {}) {
  const { container } = createFakeDocument();
  const told = [];
  const h = mountHands(container, { card: CARD, task, ownerName, agreed: '2026-01-01', send: () => {}, newId: () => 'n', matchMedia: () => ({ matches: true }), tellForgets, onForgetsTold: () => told.push(1) });
  return { container, h, told, line: () => container.querySelector('.forgets-line') };
}

test('the first piece carries the line under its buttons, no button with it; told once', () => {
  const t = table({ task: { ...piece('x'), state: 'working', hand: 'agent', versions: [] } });
  assert.equal(t.line(), null, 'no piece yet: no line');
  assert.deepEqual(t.told, []);
  t.h.receive({ type: 'task', task: piece('x') });
  const line = t.line();
  assert.equal(line.textContent, forgetsLine('Sam'));
  assert.equal(line.tag, 'p');
  assert.equal(line.querySelectorAll('button').length, 0);
  const back = t.container.querySelector('.back-of-card');
  const order = back.childNodes.map((c) => c.getAttribute('class'));
  assert.ok(order.indexOf('back-buttons') < order.indexOf('under-piece forgets-line'), 'under "Save"');
  assert.deepEqual(t.told, [1]);
  // A redraw of the same piece keeps it; told still once.
  t.h.receive({ type: 'task', task: { ...piece('x') } });
  assert.notEqual(t.line(), null);
  assert.deepEqual(t.told, [1]);
  // Version 2 of the same piece: the same back of the card, told still once.
  const v2 = piece('x');
  v2.versions = [...v2.versions, { n: 2, title: 'Your trip plan', text: 'Day 1 and 2.', tookSeconds: 60 }];
  t.h.receive({ type: 'task', task: v2 });
  assert.notEqual(t.line(), null);
  assert.deepEqual(t.told, [1]);
});

test('not told on a table that was not asked to (not Safari, or told before)', () => {
  const t = table({ task: piece('x'), tellForgets: false });
  assert.equal(t.line(), null);
  assert.deepEqual(t.told, []);
});

test('a name that comes while the piece shows: the line stays, with the name; told still once', () => {
  const t = table({ task: piece('x'), ownerName: null });
  assert.equal(t.line().textContent, forgetsLine(null));
  t.h.receive({ type: 'presence', ownerName: 'Sam' });
  assert.notEqual(t.line(), null);
  assert.equal(t.line().textContent, forgetsLine('Sam'));
  assert.deepEqual(t.told, [1]);
});
