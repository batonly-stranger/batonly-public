// The page's content policy holds for C41's files (as for C36's, hands/test/policy.test.mjs): no eval, no worker, no
// raw HTML, no inline style, no network, no outside address, no storage.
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
];

test('the folder has its files', () => {
  for (const f of ['browser-check.mjs', 'strings.mjs', 'too-old.css']) assert.ok(files.includes(f), f);
});

for (const f of files) {
  test(`${f}: nothing the content policy forbids`, () => {
    const c = code(f);
    for (const [re, name] of FORBIDDEN) assert.doesNotMatch(c, re, `${f} has ${name}`);
  });
}

test('the start-up check keeps no key: the Ed25519 pair it makes is not stored or sent anywhere', () => {
  const c = code('browser-check.mjs');
  assert.match(c, /generateKey\(\{ name: 'Ed25519' \}, false, \['sign', 'verify'\]\)/);
  assert.doesNotMatch(c, /\.put\(|\.add\(|postMessage|exportKey|\.sign\(/);
});
