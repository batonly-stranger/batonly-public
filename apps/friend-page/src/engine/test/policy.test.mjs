// The page's content policy holds for every file of the real owner channel (C67): no eval, no new Function, no
// worker, no raw HTML, no network of its own (the relay connection is given to it), no outside address, no storage of
// its own (the page's store is given to it). The two A2A extension names are names, never fetched: they are the only
// `https://` text allowed, and only as the protocol writes them.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const dir = fileURLToPath(new URL('..', import.meta.url));
const files = readdirSync(dir).filter((f) => /\.(mjs|css)$/.test(f));
const EXTENSIONS = ["'https://batonly.ai/ext/compute/v1'", "'https://batonly.ai/ext/task/v1'"];
const code = (f) => {
  let c = readFileSync(join(dir, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
  for (const e of EXTENSIONS) c = c.split(e).join("'EXT'");
  return c;
};

const FORBIDDEN = [
  [/\beval\s*\(/, 'eval'],
  [/\bnew\s+Function\b|\bFunction\s*\(/, 'new Function'],
  [/\bWorker\b|\bSharedWorker\b|serviceWorker/, 'worker'],
  [/\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser/, 'raw HTML'],
  [/\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|import\s*\(/, 'network or dynamic import'],
  [/https?:\/\//, 'outside address'],
  [/document\.cookie|localStorage|sessionStorage|indexedDB/, 'storage'],
];

test('the folder has its files', () => {
  for (const f of ['kind.mjs', 'owner-channel.mjs', 'settings.mjs', 'wire.mjs']) assert.ok(files.includes(f), f);
});

for (const f of files) {
  test(`${f}: nothing the content policy forbids`, () => {
    const c = code(f);
    for (const [re, name] of FORBIDDEN) assert.doesNotMatch(c, re, `${f} has ${name}`);
  });
}

test('the extension names are exactly the protocol\'s', () => {
  const wire = readFileSync(join(dir, 'wire.mjs'), 'utf8');
  for (const e of EXTENSIONS) assert.ok(wire.includes(e), e);
});
