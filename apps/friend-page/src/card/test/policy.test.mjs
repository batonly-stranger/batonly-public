// The page's content policy (C29: no eval, no new Function, no workers, no network, no outside address, no raw HTML, no
// inline style, no storage) holds for every file of the card, the piece's markdown (#882) with it. A source check;
// C29's build and browser test check the built page.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const dir = fileURLToPath(new URL('..', import.meta.url));
const files = readdirSync(dir).filter((f) => /\.(mjs|css)$/.test(f));

// Strip comments, so the policy is checked on code, not on words about the policy.
const code = (f) => readFileSync(join(dir, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '').replace(/\s\/\/ .*$/gm, '');

// markdown.mjs names the one scheme a link may have; that is not an address. Each such place is listed here.
const SCHEME_CHECKS = { 'markdown.mjs': ["!s.startsWith('https://')", "s.startsWith('https://', i)", 'https:\\/\\/'] };
const withoutSchemeChecks = (f, c) => (SCHEME_CHECKS[f] ?? []).reduce((acc, s) => acc.split(s).join(''), c);

const FORBIDDEN = [
  [/\beval\s*\(/, 'eval'],
  [/\bnew\s+Function\b|\bFunction\s*\(/, 'new Function'],
  [/\bWorker\b|\bSharedWorker\b|serviceWorker/, 'worker'],
  [/\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser|setHTMLUnsafe|srcdoc/, 'raw HTML'],
  [/setAttribute\(\s*['"]style['"]|\.cssText\b|\bstyle\s*=|\.style\b/, 'inline style'],
  [/\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|import\s*\(/, 'network or dynamic import'],
  [/https?:\/\//, 'outside address'],
  [/@import|url\(/, 'CSS that loads something'],
  [/document\.cookie|localStorage|sessionStorage|indexedDB/, 'storage'],
];

test('the card has its files', () => {
  for (const f of ['markdown.mjs', 'piece-model.mjs', 'piece-view.mjs', 'card.css']) assert.ok(files.includes(f), f);
});

for (const f of files) {
  test(`${f}: nothing the content policy forbids`, () => {
    const c = withoutSchemeChecks(f, code(f));
    for (const [re, name] of FORBIDDEN) assert.doesNotMatch(c, re, `${f} has ${name}`);
  });
}

test('markdown.mjs: each scheme check is where it is listed, once', () => {
  const c = code('markdown.mjs');
  for (const s of SCHEME_CHECKS['markdown.mjs']) assert.equal(c.split(s).length - 1, 1, s);
});

test('markdown.mjs makes elements and attributes only from its fixed lists, never from the input', () => {
  const c = code('markdown.mjs');
  // One createElement, its tag checked against ALLOWED first; one setAttribute, its name checked against ATTRS first.
  assert.equal(c.split('createElement(').length - 1, 1);
  assert.equal(c.split('setAttribute(').length - 1, 1);
  assert.match(c, /if \(!ALLOWED\.includes\(tag\)\) throw/);
  assert.match(c, /if \(!\(ATTRS\[tag\] \?\? \[\]\)\.includes\(k\)\) throw/);
  for (const bad of ['createElementNS', 'setAttributeNS', 'innerText', 'outerText', '.src', 'srcset', "'img'", "'style'", "'id'", "'name'"]) {
    assert.ok(!c.includes(bad), bad);
  }
});

test('the piece reaches the page only as text nodes or through markdown.mjs', () => {
  const v = code('piece-view.mjs');
  assert.match(v, /renderMarkdown\(md, parsed\(part\.text\)\)/);
  assert.doesNotMatch(v, /\.(innerText|outerText)\s*=/);
});
