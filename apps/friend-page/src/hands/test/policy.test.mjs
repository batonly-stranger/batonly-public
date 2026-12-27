// The page's content policy holds for every file of the six moments (C36): no eval, no new Function, no worker, no
// raw HTML, no inline style, no network, no outside address, no storage of its own (the page's store is given to it).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const dir = fileURLToPath(new URL('..', import.meta.url));
const files = readdirSync(dir).filter((f) => /\.(mjs|css)$/.test(f));
const code = (f) => readFileSync(join(dir, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');

const FORBIDDEN = [
  [/\beval\s*\(/, 'eval'],
  [/\bnew\s+Function\b|\bFunction\s*\(/, 'new Function'],
  [/\bWorker\b|\bSharedWorker\b|serviceWorker/, 'worker'],
  [/\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser/, 'raw HTML'],
  [/setAttribute\(\s*['"]style['"]|\.cssText\b|\bstyle\s*=/, 'inline style attribute'],
  [/\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|import\s*\(/, 'network or dynamic import'],
  [/https?:\/\//, 'outside address'],
  [/@import|url\(/, 'CSS that loads something'],
  [/document\.cookie|localStorage|sessionStorage|indexedDB/, 'storage'],
  [/setAttribute\(\s*['"]href['"]/, 'a link made from data'],
];

test('the folder has its files', () => {
  for (const f of ['forgets.mjs', 'hands-view.mjs', 'hands.css', 'moment.mjs', 'strings.mjs', 'terms-agree.mjs']) assert.ok(files.includes(f), f);
});

for (const f of files) {
  test(`${f}: nothing the content policy forbids`, () => {
    const c = code(f);
    for (const [re, name] of FORBIDDEN) assert.doesNotMatch(c, re, `${f} has ${name}`);
  });
}

test('the owner\'s words and the agent\'s go in as text: no attribute is set from them', () => {
  const c = code('hands-view.mjs');
  assert.doesNotMatch(c, /setAttribute\([^)]*(question|ownerName|name\b|slip\.text|heading)/);
});
