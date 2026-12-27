// A browser too old for the page gets one sentence, not a broken page (C41, #1442). The oldest browsers promised are
// N8's (design note part one; mvp-decisions.md): Chrome, Edge and Android Chrome 137, Firefox 129, Safari and iOS 17.0.
// Here: the sentence in index.html is TOO_OLD, word for word, as plain text; the CSS gate and the start-up check agree;
// the check runs before the page draws anything. The browsers themselves are tried in tests/devices.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { SAFETY_SETTING, TOO_OLD } from '../strings.mjs';
import { OLDEST, TOO_OLD_ATTRIBUTE, browserFits, missingFeatures, tooOldKind } from '../browser-check.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const INDEX = read('../../../index.html');
const MAIN = read('../../main.ts');
const CSS = read('../too-old.css');

test('index.html holds the sentence as plain text, word for word, before the page', () => {
  const m = INDEX.match(/<p class="too-old">([^<]*)<\/p>/);
  assert.ok(m, 'index.html has <p class="too-old">');
  assert.equal(m[1], TOO_OLD);
  assert.ok(INDEX.indexOf('class="too-old"') < INDEX.indexOf('id="app"'));
  assert.equal(INDEX.match(/class="too-old"/g).length, 1, 'one sentence, nothing else');
  assert.match(INDEX, /<link rel="stylesheet" href="\/src\/devices\/too-old\.css" \/>/);
});

test('the page is light only: index.html says so before any style loads', () => {
  assert.match(INDEX, /<meta name="color-scheme" content="light" \/>/);
});

test('main.ts runs the check before the page is drawn, and draws nothing when it fails', () => {
  const code = MAIN.replace(/^\s*\/\/.*$/gm, '');
  assert.match(code, /if \(await browserFits\(document\)\) mount\(App, \{ target: root \}\);/);
  assert.equal(code.match(/\bmount\(/g).length, 1, 'mount is called in one place, behind the check');
});

test('the CSS gate: the sentence shows by itself without :has() or contain-intrinsic-size: auto, else only on the check\'s word', () => {
  assert.match(CSS, /@supports selector\(:has\(a\)\) and \(contain-intrinsic-size: auto 1px\) \{\s*\.too-old \{ display: none; \}\s*\}/);
  assert.match(CSS, new RegExp(`html\\[${TOO_OLD_ATTRIBUTE}\\] \\.too-old:not\\(:empty\\) \\{ display: block; \\}`));
  assert.match(CSS, new RegExp(`html\\[${TOO_OLD_ATTRIBUTE}\\] #app \\{ display: none; \\}`));
  assert.match(CSS, /color: #000; background: #fff;/);
});

test('the oldest browsers are N8\'s (mvp-decisions.md: "Chrome, Edge and Android Chrome 137, Firefox 129, Safari and iOS 17.0")', () => {
  assert.deepEqual({ ...OLDEST }, { chrome: 137, edge: 137, androidChrome: 137, firefox: 129, safari: '17.0', iosSafari: '17.0' });
});

// A window with everything a promised browser has; `without` takes one thing away.
function fakeWindow(without = null, { ed25519 = 'ok' } = {}) {
  const supports = (a, b) => {
    const q = b === undefined ? a : `${a}: ${b}`;
    if (q === 'selector(:has(a))') return without !== 'css-has';
    if (q === 'width: 1cqw') return without !== 'css-container-units';
    if (q === 'contain-intrinsic-size: auto 1px') return without !== 'css-intrinsic-auto';
    return false;
  };
  const made = [];
  const w = {
    WebAssembly: without === 'webassembly' ? undefined : { instantiate() {} },
    HTMLElement: function HTMLElement() {},
    CSS: { supports },
    crypto: {
      subtle: {
        async generateKey(alg, extractable, uses) {
          made.push({ alg, extractable, uses });
          if (ed25519 === 'refused') throw new Error('NotSupportedError');
          if (ed25519 === 'hangs') return new Promise(() => {});
          return { privateKey: { extractable: ed25519 === 'copyable' ? true : extractable }, publicKey: {} };
        },
      },
    },
    made,
  };
  if (without !== 'inert') w.HTMLElement.prototype.inert = false;
  return w;
}

test('a promised browser lacks nothing; the key is tried once, not copyable, and dropped', async () => {
  const w = fakeWindow();
  assert.deepEqual(await missingFeatures(w), []);
  assert.deepEqual(w.made, [{ alg: { name: 'Ed25519' }, extractable: false, uses: ['sign', 'verify'] }]);
});

test('each thing the page needs, missing, is named', async () => {
  for (const f of ['webassembly', 'inert', 'css-has', 'css-container-units', 'css-intrinsic-auto']) {
    assert.deepEqual(await missingFeatures(fakeWindow(f)), [f], f);
  }
  assert.deepEqual(await missingFeatures(fakeWindow(null, { ed25519: 'refused' })), ['ed25519']);
  assert.deepEqual(await missingFeatures(fakeWindow(null, { ed25519: 'copyable' })), ['ed25519']);
  const noCrypto = fakeWindow();
  delete noCrypto.crypto;
  assert.deepEqual(await missingFeatures(noCrypto), ['ed25519']);
  const noCss = fakeWindow();
  delete noCss.CSS;
  assert.deepEqual(await missingFeatures(noCss), ['css-has', 'css-container-units', 'css-intrinsic-auto']);
});

test('a key that never comes counts as missing: the sentence, not a blank page', async () => {
  assert.deepEqual(await missingFeatures(fakeWindow(null, { ed25519: 'hangs' }), { waitMs: 20 }), ['ed25519']);
});

test('a check that throws counts as missing, never as a broken page', async () => {
  const w = fakeWindow();
  w.CSS = { supports() { throw new Error('old'); } };
  assert.deepEqual(await missingFeatures(w), ['css-has', 'css-container-units', 'css-intrinsic-auto']);
});

test('too old or a safety setting: only a browser that makes the key and lacks only WebAssembly is "setting" (Dee, case (a))', () => {
  assert.equal(tooOldKind([]), null);
  assert.equal(tooOldKind(['webassembly']), 'setting'); // an iPhone in Lockdown Mode: Safari 17 or later, no WebAssembly
  assert.equal(tooOldKind(['webassembly', 'ed25519']), 'old');
  assert.equal(tooOldKind(['ed25519']), 'old');
  assert.equal(tooOldKind(['inert']), 'old');
});

test('browserFits with a safety setting: the sentence that is true for that person, as text', async () => {
  const sentence = { textContent: TOO_OLD };
  const attrs = new Map();
  const doc = { defaultView: fakeWindow('webassembly'), querySelector: (q) => (q === '.too-old' ? sentence : null), documentElement: { setAttribute: (k, v) => attrs.set(k, v) } };
  assert.equal(await browserFits(doc), false);
  assert.equal(sentence.textContent, SAFETY_SETTING);
  assert.equal(attrs.get(TOO_OLD_ATTRIBUTE), 'webassembly');
  const old = { textContent: TOO_OLD };
  const doc2 = { ...doc, defaultView: fakeWindow(null, { ed25519: 'refused' }), querySelector: () => old };
  assert.equal(await browserFits(doc2), false);
  assert.equal(old.textContent, TOO_OLD);
});

test('browserFits: true draws the page; false marks <html> so the sentence shows', async () => {
  const attrs = new Map();
  const doc = (w) => ({ defaultView: w, documentElement: { setAttribute: (k, v) => attrs.set(k, v) } });
  assert.equal(await browserFits(doc(fakeWindow())), true);
  assert.equal(attrs.size, 0);
  assert.equal(await browserFits(doc(fakeWindow(null, { ed25519: 'refused' }))), false);
  assert.equal(attrs.get(TOO_OLD_ATTRIBUTE), 'ed25519');
});
