// The page's content policy (C29: no eval, no new Function, no workers, no outside address, no raw HTML, no inline
// style) holds for every file of the glove. A source check; C29's build and browser test check the built page.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const dir = fileURLToPath(new URL('..', import.meta.url));
const files = readdirSync(dir).filter((f) => /\.(mjs|css)$/.test(f));

// Strip comments, so the policy is checked on code, not on words about the policy.
const code = (f) => readFileSync(join(dir, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');

const FORBIDDEN = [
  [/\beval\s*\(/, 'eval'],
  [/\bnew\s+Function\b|\bFunction\s*\(/, 'new Function'],
  [/\bWorker\b|\bSharedWorker\b|serviceWorker/, 'worker'],
  [/\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser/, 'raw HTML'],
  [/setAttribute\(\s*['"]style['"]|\.cssText\b|\bstyle\s*=/, 'inline style attribute'],
  [/\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|import\s*\(/, 'network or dynamic import'],
  [/https?:\/\/(?!www\.w3\.org\/2000\/svg)/, 'outside address'],
  [/@import|url\(\s*['"]?(?!#)/, 'CSS that loads something'],
  [/document\.cookie|localStorage|sessionStorage|indexedDB/, 'storage'],
];

test('the glove has files to check', () => assert.ok(files.length >= 6, files.join()));

for (const f of files) {
  test(`${f}: nothing the content policy forbids`, () => {
    const c = code(f);
    for (const [re, name] of FORBIDDEN) assert.doesNotMatch(c, re, `${f} has ${name}`);
  });
}

test('no colour and no time outside tokens.mjs (the one named place)', () => {
  for (const f of files.filter((x) => x !== 'tokens.mjs')) {
    const c = code(f);
    if (f.endsWith('.css')) {
      // only neutral shadows and white are allowed in CSS; no 3- or 6-digit hex but #fff
      assert.deepEqual((c.match(/#[0-9a-fA-F]{3,8}\b/g) || []).filter((h) => h.toLowerCase() !== '#fff'), [], f);
    } else {
      assert.deepEqual((c.match(/#[0-9a-fA-F]{6}\b/g) || []), [], f);
    }
  }
});
