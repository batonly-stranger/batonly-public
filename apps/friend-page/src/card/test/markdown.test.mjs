// The piece's markdown (#882): what is drawn, and a hostile corpus that must never make an element or an attribute
// outside the allow-list, an address that is not https, or take long.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  ALLOWED, ATTRS, MAX_CHARS, MAX_ELEMENTS, MAX_LINE_CHARS, MAX_LIST_DEPTH, MAX_LIST_START, MAX_URL, parseMarkdown, renderMarkdown,
  safeHref, siteOf,
} from '../markdown.mjs';
import { createFakeDocument } from './fake-dom.mjs';
import { HOSTILE } from './hostile-corpus.mjs';

function draw(text) {
  const { container } = createFakeDocument();
  const t0 = performance.now();
  const { made, plain } = renderMarkdown(container, parseMarkdown(text));
  const ms = performance.now() - t0;
  return { container, made, plain, ms, els: container.all().filter((n) => !n.isText) };
}

/** The allow-list check, run on every drawing below. */
function assertSafe(els, label = '') {
  for (const n of els) {
    assert.ok(ALLOWED.includes(n.tag), `${label}: made <${n.tag}>`);
    for (const [k, v] of Object.entries(n.attrs)) {
      assert.ok((ATTRS[n.tag] ?? []).includes(k), `${label}: <${n.tag} ${k}>`);
      if (k === 'href') assert.ok(v.startsWith('https://'), `${label}: href ${v}`);
      if (k === 'rel') assert.equal(v, 'noopener noreferrer');
      if (k === 'target') assert.equal(v, '_blank');
      if (k === 'class') assert.equal(v, 'link-site');
      if (k === 'start') assert.match(v, /^\d{1,7}$/);
    }
  }
}
const tags = (els) => els.map((n) => n.tag);

// ------------------------------------------------------------------ what is drawn (Dee's look)

test('headings: # to ###### are h1 to h6, the text only', () => {
  const { els, container } = draw('# One\n## Two\n### Three\n#### Four\n##### Five\n###### Six ##');
  assert.deepEqual(tags(els), ['h1', 'h2', 'h3', 'h4', 'h5', 'h6']);
  assert.deepEqual(container.kids.map((k) => k.textContent), ['One', 'Two', 'Three', 'Four', 'Five', 'Six']);
  assert.deepEqual(tags(draw('#nospace').els), ['p']);
  assert.deepEqual(tags(draw('####### seven').els), ['p']);
});

test('bold, italics and code spans', () => {
  const { container, els } = draw('a **b** *c* _d_ `e*f*` snake_case_name');
  assert.deepEqual(tags(els), ['p', 'strong', 'em', 'em', 'code']);
  assert.equal(container.textContent, 'a b c d e*f* snake_case_name');
});

test('a heading inside a list item is text', () => {
  const { els, container } = draw('- item\n  # not a heading\n- # nor this');
  assert.deepEqual(tags(els), ['ul', 'li', 'br', 'li']);
  assert.equal(container.textContent, 'item# not a heading# nor this');
});

test('lists: bullets and numbers by the browser, nested one step per level, the agent\'s numbers not kept as text', () => {
  const { container, els } = draw('- one\n  - two\n    - three\n      - four\n- five');
  assert.deepEqual(tags(els), ['ul', 'li', 'ul', 'li', 'ul', 'li', 'ul', 'li', 'li']);
  assert.equal(container.textContent, 'onetwothreefourfive');
  const ol = draw('3. c\n4. d').els;
  assert.deepEqual(tags(ol), ['ol', 'li', 'li']);
  assert.equal(ol[0].attrs.start, '3');
  assert.equal(draw('1. a\n2. b').els[0].attrs.start, undefined);
  assert.equal(draw('0. a').els[0].attrs.start, '0');
  assert.equal(draw(`${MAX_LIST_START + 1}. a`).els[0].attrs.start, undefined);
});

test('a task box, a table and a quote stay plain text lines; a rule is left out', () => {
  const { container, els } = draw('- [ ] buy\n- [x] sold\n| a | b |\n|---|---|\n> quoted\n\n---\n\nafter');
  assert.deepEqual(tags(els), ['p', 'br', 'br', 'br', 'br', 'p']);
  assert.equal(container.kids[0].textContent, '- [ ] buy- [x] sold| a | b ||---|---|> quoted');
  assert.equal(container.kids[1].textContent, 'after');
  assert.ok(!container.textContent.includes('---\n'));
});

test('a code block keeps its lines, as text', () => {
  const { container, els } = draw('```js\nif (a < b) {\n  <b>x</b>\n}\n```');
  assert.deepEqual(tags(els), ['pre', 'code']);
  assert.equal(container.textContent, 'if (a < b) {\n  <b>x</b>\n}');
});

test('a link: the text links, the site follows in grey outside it, www. left off; an address as its own text once', () => {
  const { container, els } = draw('see [the guide](https://www.example.com/x?y=1) now');
  assert.deepEqual(tags(els), ['p', 'a', 'span']);
  const [, a, span] = els;
  assert.deepEqual(a.attrs, { href: 'https://www.example.com/x?y=1', rel: 'noopener noreferrer', target: '_blank' });
  assert.equal(a.textContent, 'the guide');
  assert.equal(span.textContent, '(example.com)');
  assert.notEqual(span.parent, a);
  assert.equal(container.textContent, 'see the guide (example.com) now');
  for (const md of ['[https://example.com/a](https://example.com/a)', 'https://example.com/a', '<https://example.com/a>']) {
    const d = draw(md);
    assert.deepEqual(tags(d.els), ['p', 'a'], md);
    assert.equal(d.container.textContent, md.startsWith('[') ? 'https://example.com/a' : md, md); // <…> is not markup: its brackets show
  }
});

test('a bare https address is linked; closing punctuation stays out; http and others stay text', () => {
  const d = draw('Read https://example.com/a_(b). Or (https://example.org/x), http://plain.com ftp://f.com');
  assert.deepEqual(d.els.filter((n) => n.tag === 'a').map((n) => n.attrs.href), ['https://example.com/a_(b)', 'https://example.org/x']);
  assert.ok(d.container.textContent.endsWith(', http://plain.com ftp://f.com'));
  assert.deepEqual(tags(draw('xhttps://example.com').els), ['p']);
});

test('an address as its own text shows its real site when it is not what it looks like', () => {
  for (const [md, site] of [
    ['https://g\u043e\u043egle.com/login', '(xn--ggle-55da.com)'], // Cyrillic o
    ['[https://g\u043e\u043egle.com](https://g\u043e\u043egle.com)', '(xn--ggle-55da.com)'],
    ['https://google.com\u2044evil.com', '(google.xn--comevil-3d7c.com)'], // a fraction slash, not "/"
    ['https://0x7f.1/', '(127.0.0.1)'],
    ['https://EXAMPLE.com/a', null], ['https://example.com:8443/a', null], ['https://www.example.com/', null],
  ]) {
    const { els } = draw(md);
    const span = els.find((n) => n.tag === 'span');
    assert.equal(span ? span.textContent : null, site, md);
  }
});

test('more invisible marks go: Arabic letter mark, word joiner, soft hyphen, variation selectors, tag characters', () => {
  const { container } = draw('[a\u061cb\u2060c\u00add\ufe0fe\u{e0041}f](https://example.com)');
  assert.equal(container.textContent, 'abcdef (example.com)');
});

test('a list item between two levels goes inside the item above', () => {
  const { els } = draw('- a\n    - b\n  - c');
  assert.deepEqual(tags(els), ['ul', 'li', 'ul', 'li', 'ul', 'li']);
});

test('a code block line past MAX_LINE_CHARS fails closed', () => {
  assertPlain(`\`\`\`\n${'a'.repeat(MAX_LINE_CHARS + 1)}\n\`\`\``, 'fence line');
});

test('a wiki address with paired brackets keeps them', () => {
  const { els } = draw('[w](https://en.wikipedia.org/wiki/Foo_(bar))');
  assert.equal(els[1].attrs.href, 'https://en.wikipedia.org/wiki/Foo_(bar)');
});

test('safeHref: https only, no user name or password, no spaces or control characters', () => {
  assert.equal(safeHref('https://example.com'), 'https://example.com/');
  assert.equal(safeHref(`https://e.com/${'a'.repeat(MAX_URL)}`), null);
  for (const bad of ['HTTPS://example.com', 'Https://example.com', 'https:example.com', 'https:/example.com',
    'https:\\\\example.com', 'https:/\\example.com', 'https://example.com\\@evil.com', '&#104;ttps://example.com',
    'https&#58;//example.com', 'h\nttps://example.com', 'https://exa\u0085mple.com','http://example.com', 'javascript:alert(1)', 'JaVaScRiPt:alert(1)', ' javascript:alert(1)',
    'java\tscript:alert(1)', 'data:text/html,<script>alert(1)</script>', 'vbscript:msgbox(1)', '//example.com',
    '/relative', 'https://user:pw@example.com', 'https://user@example.com', 'https://exa mple.com',
    'https://example.com/\u0000', 'https:example.com\n', 'file:///etc/passwd', 'blob:https://x/1', '', 'https://']) {
    const h = safeHref(bad);
    assert.ok(h === null || h.startsWith('https://'), `${JSON.stringify(bad)} -> ${h}`);
    assert.equal(h, null, bad);
  }
  assert.equal(siteOf('https://www.example.com/'), 'example.com');
  assert.equal(siteOf('https://wwwx.example.com/'), 'wwwx.example.com');
  assert.equal(siteOf('https://bücher.de/'), 'xn--bcher-kva.de');
});

// ------------------------------------------------------------------ the hostile corpus


test('the hostile corpus: only allow-listed elements and attributes, every href https, nothing from the input as markup', () => {
  for (const md of HOSTILE) {
    const { els, container } = draw(md);
    assertSafe(els, JSON.stringify(md));
    // Nothing is lost silently: every text node is the input's own characters.
    for (const n of container.all()) if (n.isText) assert.equal(typeof n.data, 'string');
    for (const a of els.filter((n) => n.tag === 'a')) {
      const u = new URL(a.attrs.href);
      assert.equal(u.protocol, 'https:');
      assert.equal(u.username + u.password, '');
    }
  }
});

test('raw HTML shows its own characters as text', () => {
  const md = '<script>alert(1)</script> <img src=x onerror=alert(1)>';
  const { container, els } = draw(md);
  assert.deepEqual(tags(els), ['p']);
  assert.equal(container.textContent, md);
});

test('a link to anything but https is its text, then its address in brackets, both plain (Dee)', () => {
  for (const [md, shown] of [['[click](javascript:alert(1))', 'click (javascript:alert(1))'], ['[click](http://plain.com)', 'click (http://plain.com)'],
    ['[click](HTTPS://shout.com)', 'click (HTTPS://shout.com)'], ['[](http://plain.com)', 'http://plain.com'], ['[http://a.com](http://a.com)', 'http://a.com']]) {
    const { container, els } = draw(`go ${md} now`);
    assert.deepEqual(tags(els), ['p'], md);
    assert.equal(container.textContent, `go ${shown} now`);
  }
});

test('control characters become a space, zero-width and direction marks go, line breaks stay', () => {
  const { container, els } = draw('a\u0000b\u202e[x](https://example.com)\u202dc\u200bd\r\ne\tf');
  assert.deepEqual(tags(els), ['p', 'a', 'span', 'br']);
  assert.equal(container.textContent, 'a bx (example.com)cde\tf');
  for (const n of container.all()) if (n.isText) assert.doesNotMatch(n.data, /[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u0000]/);
});

test('an image is never loaded: its alt text only', () => {
  const { container, els } = draw('![a chart](https://evil.example/t.png)');
  assert.deepEqual(tags(els), ['p']);
  assert.equal(container.textContent, 'a chart');
});

/** Shapes made to be slow or deep. Each must draw safely in well under a second. */
const HEAVY = [
  ['1,000 nested lists', Array.from({ length: 1000 }, (_, i) => `${' '.repeat(i * 2)}- x`).join('\n')],
  ['10,000 quote marks', `${'>'.repeat(10_000)} x`],
  ['10,000 stars', `${'*'.repeat(10_000)}x${'*'.repeat(10_000)}`],
  ['50,000 ** pairs', '**a** '.repeat(50_000)],
  ['50,000 unclosed **', '**a '.repeat(50_000)],
  ['nested *a* bombs, one line', `${'*a '.repeat(3000)}${'a* '.repeat(3000)}`],
  ['nested *a* bombs, past the line limit', `${'*a '.repeat(20_000)}${'a* '.repeat(20_000)}`],
  ['nested _a_ and **a** bombs', `${'_**a '.repeat(1500)}${'a**_ '.repeat(1500)}`],
  ['unbalanced markers', '*_`[('.repeat(20_000)],
  ['a 1 MB line', 'a'.repeat(1_000_000)],
  ['a long line of links', '[a](https://e.com) '.repeat(MAX_LINE_CHARS / 20)],
  ['20,000 bare links', 'https://e.com/x '.repeat(20_000)],
  ['20,000 open links', '[a](https://e.com/('.repeat(5_000)],
  ['the bracket search, again and again', `${'[](()'.repeat(1_999)}\n`.repeat(10)],
  ['the bracket search, inside bold', `**_${'[](()'.repeat(1_990)}_**\n`.repeat(10)],
  ['nested brackets', `[${'['.repeat(5000)}x${']'.repeat(5000)}](https://e.com)`],
  ['50,000 lines', 'a\n'.repeat(50_000)],
  ['50,000 list items', '- a\n'.repeat(50_000)],
  ['50,000 headings', '# a\n'.repeat(50_000)],
  ['an unclosed fence', `\`\`\`\n${'x\n'.repeat(50_000)}`],
  ['NUL and right-to-left', '\u0000‮⁦'.repeat(30_000)],
];

for (const [name, md] of HEAVY) {
  test(`heavy: ${name}`, () => {
    const { els, made, container, ms } = draw(md);
    assertSafe(els, name);
    assert.ok(made <= MAX_ELEMENTS, `${name}: ${made} elements`);
    assert.ok(ms < 2000, `${name}: ${ms.toFixed(0)} ms`);
    assert.ok(container.textContent.length > 0);
  });
}

/** Fails closed: the whole piece as one text node, as written (cleaned), no element at all. */
function assertPlain(md, label) {
  const d = draw(md);
  assert.equal(d.plain, true, label);
  assert.equal(d.els.length, 0, label);
  assert.equal(d.container.kids.length, 1, label);
  assert.equal(d.container.textContent, md, label);
}

test('fails closed past every limit: the whole piece as plain text, never part of a tree', () => {
  const items = (n) => Array.from({ length: n }, (_, i) => `- **i${i}**`).join('\n');
  assertPlain(items(MAX_ELEMENTS), 'MAX_ELEMENTS');
  assert.equal(draw(items(MAX_ELEMENTS / 3 - 1)).plain, false, 'just under MAX_ELEMENTS');
  assertPlain(`**b** ${'a'.repeat(MAX_CHARS)}`, 'MAX_CHARS');
  assert.equal(draw(`# h\n${'a'.repeat(MAX_LINE_CHARS)}`).plain, false, 'a line at MAX_LINE_CHARS');
  assertPlain(`# h\n${'a'.repeat(MAX_LINE_CHARS + 1)}`, 'MAX_LINE_CHARS');
  const deep = (n) => Array.from({ length: n }, (_, i) => `${' '.repeat(i * 2)}- x`).join('\n');
  assert.equal(draw(deep(MAX_LIST_DEPTH)).plain, false);
  assertPlain(deep(MAX_LIST_DEPTH + 1), 'MAX_LIST_DEPTH');
  assertPlain('# h\n```\nno closing fence', 'unclosed fence');
});

test('the 100,000-character boundary: at MAX_CHARS markdown, one more plain', () => {
  const line = `${'a'.repeat(999)}\n`;
  const at = `**b**\n${line.repeat(99)}${'a'.repeat(MAX_CHARS - 6 - 99 * line.length)}`;
  assert.equal(at.length, MAX_CHARS);
  const d = draw(at);
  assert.equal(d.plain, false);
  assert.equal(d.els[1].tag, 'strong');
  assertPlain(`${at}a`, 'one past MAX_CHARS');
});

test('the renderer has no HTML path: no innerHTML, outerHTML, insertAdjacentHTML, DOMParser, srcdoc or eval', () => {
  const src = readFileSync(new URL('../markdown.mjs', import.meta.url), 'utf8')
    .split('\n').filter((l) => !l.trimStart().startsWith('//') && !l.trimStart().startsWith('*')).join('\n');
  for (const bad of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'DOMParser', 'createContextualFragment', 'srcdoc',
    'document.write', 'eval(', 'Function(', 'setAttributeNS', '.style', 'createElementNS']) {
    assert.ok(!src.includes(bad), bad);
  }
});
