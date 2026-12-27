// The page's content policy (C29, N7) on the source of the list (C33): no eval, no workers, no network, no outside
// address, no raw HTML, no inline style, no cookie, no log, and no storage but the page's store (key/store.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const dir = fileURLToPath(new URL('..', import.meta.url));
const files = readdirSync(dir).filter((f) => /\.(mjs|css)$/.test(f));
const code = (f) => readFileSync(join(dir, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '').replace(/\s\/\/ .*$/gm, '');

const FORBIDDEN = [
  [/\beval\s*\(/, 'eval'],
  [/\bnew\s+Function\b|\bFunction\s*\(/, 'new Function'],
  [/\bWorker\b|\bSharedWorker\b|serviceWorker/, 'worker'],
  [/\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser|setHTMLUnsafe/, 'raw HTML'],
  [/setAttribute\(\s*['"]style['"]|\.cssText\b|\bstyle\s*=/, 'inline style attribute'],
  [/\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|import\s*\(/, 'network or dynamic import'],
  [/https?:\/\//, 'outside address'],
  [/@import|url\(/, 'CSS that loads something'],
  [/cookie/i, 'cookie'],
  [/\bconsole\./, 'a log (the link holds a secret)'],
  [/indexedDB|localStorage|sessionStorage|\bcaches\b/, 'a store other than the page\'s own (key/store.mjs)'],
];

test('the folder has its files', () => {
  for (const f of ['settings.mjs', 'strings.mjs', 'owner-name.mjs', 'link.mjs', 'list-model.mjs', 'list-view.mjs', 'page.mjs', 'when.mjs', 'list.css']) {
    assert.ok(files.includes(f), f);
  }
});

for (const f of files) {
  test(`${f}: nothing the content policy forbids`, () => {
    const c = code(f);
    for (const [re, name] of FORBIDDEN) assert.doesNotMatch(c, re, `${f} has ${name}`);
  });
}

test('the only link the list makes is the page\'s own /terms, opened in a new tab without opener or referrer', () => {
  const v = code('list-view.mjs');
  assert.equal([...v.matchAll(/setAttribute\('href'/g)].length, 1);
  assert.match(v, /setAttribute\('href', TERMS_PATH\)/);
  assert.match(v, /setAttribute\('rel', 'noopener noreferrer'\)/);
  assert.match(code('settings.mjs'), /TERMS_PATH = '\/terms'/);
});

test('names and titles go in as text: textContent only', () => {
  for (const f of files.filter((x) => x.endsWith('.mjs'))) assert.doesNotMatch(code(f), /\.(innerText|outerText)\s*=/, f);
});

test('the address bar is changed in one place, with replaceState (no new history entry)', () => {
  const all = files.filter((f) => f.endsWith('.mjs')).map((f) => [f, code(f)]);
  const where = all.filter(([, c]) => /history\./.test(c)).map(([f]) => f);
  assert.deepEqual(where, ['link.mjs']);
  assert.doesNotMatch(code('link.mjs'), /pushState|location\.(assign|replace|href\s*=)/);
});
