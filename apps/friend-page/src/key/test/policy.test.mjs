// The page's content policy (C29, N7: no eval, no new Function, no workers, no outside address, no raw HTML, no
// inline style, no cookie) and N8's key rules, checked on the source of every file of the friend's key (C32).
// The browser test (core-wasm/browser-test) runs the code itself under the real policy.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const dir = fileURLToPath(new URL('..', import.meta.url));
const files = readdirSync(dir).filter((f) => /\.(mjs|css)$/.test(f));

// Strip comments, so the rules are checked on code, not on words about them.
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
  [/\bconsole\./, 'a log (nothing here may print key material)'],
  [/wrapKey|unwrapKey/, 'a wrapped key'],
];

test('the folder has its files', () => {
  for (const f of ['settings.mjs', 'store.mjs', 'wipe.mjs', 'friend-key.mjs', 'forget.mjs', 'forget-view.mjs', 'persist.mjs', 'strings.mjs', 'forget.css']) {
    assert.ok(files.includes(f), f);
  }
});

for (const f of files) {
  test(`${f}: nothing the content policy forbids`, () => {
    const c = code(f);
    for (const [re, name] of FORBIDDEN) assert.doesNotMatch(c, re, `${f} has ${name}`);
  });
}

test('storage: IndexedDB only in store.mjs and wipe.mjs; the other stores only cleared, by wipe.mjs', () => {
  for (const f of files) {
    const c = code(f);
    assert.doesNotMatch(c, /getDirectory/, `${f}: the origin's private file system is not used (wipe.mjs)`);
    if (!['store.mjs', 'wipe.mjs'].includes(f)) {
      assert.doesNotMatch(c, /indexedDB|localStorage|sessionStorage|\bcaches\b/, f);
    }
  }
  const w = code('wipe.mjs');
  assert.doesNotMatch(w, /\.(setItem|getItem|put|match|open)\(/, 'wipe.mjs only deletes');
});

test('N8: the device key is made non-extractable, and only its public half is ever exported', () => {
  const all = files.filter((f) => f.endsWith('.mjs')).map((f) => [f, code(f)]);
  const gens = all.flatMap(([f, c]) => [...c.matchAll(/generateKey\(([^;]*?)\)/g)].map((m) => [f, m[1]]));
  assert.equal(gens.length, 1, 'one place makes keys');
  assert.match(gens[0][1], /\{ name: 'Ed25519' \}, false, \['sign', 'verify'\]/);
  const exports = all.flatMap(([f, c]) => [...c.matchAll(/exportKey\(([^)]*)\)/g)].map((m) => m[1]));
  assert.deepEqual(exports, ["'raw', pair.publicKey"]);
});
