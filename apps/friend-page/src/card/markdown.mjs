// The agent's markdown in a piece (#882), drawn safely. SECURITY-SENSITIVE: the piece is UNTRUSTED TEXT from the agent.
//
// Two parts:
// - `parseMarkdown(text)`: a plain-data tree, no DOM. A hand-written line scanner with an explicit stack for lists and
//   an inline scanner: no library, no regular expression that can backtrack, linear in each line (one pass per inline
//   level; a link's bracket search stops at the next "[" or "]", so it never runs over the same text twice).
//   Recursion is bounded by constants (MAX_INLINE_DEPTH, MAX_LIST_DEPTH), never by the input.
// - `renderMarkdown(container, tree)`: the DOM, built only with `createElement` of a tag from ALLOWED, `setAttribute`
//   of a name from ATTRS for that tag, and `createTextNode`. No HTML path exists: nothing here parses or writes HTML
//   (no DOM call that takes markup, no DOMParser, no srcdoc; scripts/check-dist.mjs and test/policy.test.mjs check
//   it), nothing is entity-decoded, and no tag or attribute name ever comes from the input.
//
// Before parsing, the text is cleaned for display (the Save button keeps the raw text): control characters but line
// breaks and tabs become a space, and zero-width and direction marks are removed (CONTROL and INVISIBLE, the same as a
// saved file's name in piece-model.mjs), so no text can turn round a link or hide in one.
//
// What is drawn (the allow-list; Dee's look, 16 Dec; Randy's read, 16 Dec):
// - paragraphs and line breaks (p, br);
// - headings h1 to h6 for # to ######, only at the top level (inside a list item a # line is text); card.css draws
//   every level the same, a bold line at the piece's own size;
// - bold (strong) and italics (em), two levels deep (deeper markers stay text);
// - lists (ul, ol, li) with the browser's own bullets and numbers; an ordered list starts at the agent's first number
//   (`start`, a parsed whole number from 0 to MAX_LIST_START);
// - code spans (code) and fenced blocks (pre > code), as text. A fence is found by the one rule Save uses
//   (fences.mjs: three or more backticks or tildes, closed by the same mark at least as long), on the line as the
//   agent wrote it, so the block drawn is the block Save hands over;
// - links (a) to an https address only (see safeHref), with rel="noopener noreferrer" and target="_blank"; after the
//   link, not part of it, its site in brackets (span.link-site, grey in card.css), unless the link's text is its
//   address and that address is plain ASCII whose host is the one the browser reads (so a look-alike address, such as
//   one in Cyrillic letters or a number the browser reads as 127.0.0.1, always shows its real site). A bare https
//   address in the text is linked the same way.
// Attributes made: href, rel and target on a, start on ol, class="link-site" on span; nothing else.
// Everything else is text as the agent wrote it: raw HTML and entities (their characters show), an image (its alt text
// only, nothing is fetched), a link that is refused (its text, then its address in brackets, both plain, Dee),
// <https://...> (its angle brackets show; the address inside is linked as a bare one),
// tables, quotes, task boxes, setext headings and strikethrough. A line of only dashes (a rule) is left out, with a
// paragraph's space in its place.
//
// Limits, failing closed: a piece longer than MAX_CHARS, a line longer than MAX_LINE_CHARS, lists nested deeper than
// MAX_LIST_DEPTH, a code block with no closing fence, or more than MAX_ELEMENTS elements, and the whole piece is drawn
// as plain text (cleaned as above), never as part of a tree. A link's address is at most MAX_URL characters.

import { closesFence, insideFence, openingFence } from './fences.mjs';
import { CONTROL, INVISIBLE } from './piece-model.mjs';

export const MAX_CHARS = 100_000;
export const MAX_LINE_CHARS = 10_000;
export const MAX_ELEMENTS = 5_000;
export const MAX_LIST_DEPTH = 8;
export const MAX_INLINE_DEPTH = 2;
export const MAX_LIST_START = 1_000_000;
/** The longest link address (the same as a pairing link's payload, list/link.mjs). */
export const MAX_URL = 2_048;
/** Every element the renderer can make. */
export const ALLOWED = Object.freeze(['p', 'br', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'strong', 'em', 'code', 'pre', 'ul', 'ol', 'li', 'a', 'span']);
/** Every attribute the renderer can set, by tag. */
export const ATTRS = Object.freeze({ a: Object.freeze(['href', 'rel', 'target']), ol: Object.freeze(['start']), span: Object.freeze(['class']) });

const ESCAPABLE = new Set(['\\', '`', '*', '_', '[', ']', '(', ')', '#', '+', '-', '.', '!', '<', '>', '|', '{', '}']);
const isSpace = (c) => c === ' ' || c === '\t';
const isWordChar = (c) => c !== undefined && /[\p{L}\p{N}]/u.test(c);
/** A tree node: no prototype, so nothing in the input can reach one through a key. */
const N = (fields) => Object.assign(Object.create(null), fields);

/** The text as drawn: line breaks kept, other control characters a space, zero-width and direction marks removed. */
export function cleanForDisplay(text) {
  return String(text ?? '').replace(/\r\n?/g, '\n').replace(INVISIBLE, '').replace(CONTROL, (c) => (c === '\n' || c === '\t' ? c : ' '));
}

// ---------------------------------------------------------------- blocks

/** Leading spaces (a tab counts as 4). */
function indentOf(line) {
  let n = 0;
  for (const c of line) {
    if (c === ' ') n++;
    else if (c === '\t') n += 4;
    else break;
  }
  return n;
}

function stripIndent(line) {
  let i = 0;
  while (i < line.length && isSpace(line[i])) i++;
  return line.slice(i);
}

/** A task box ("[ ]", "[x]") stays a plain text line (Dee). */
const isTaskBox = (rest) => rest.length >= 3 && rest[0] === '[' && ' xX'.includes(rest[1]) && rest[2] === ']';

/** `{ordered, number, rest}` when the line starts a list item, else null. */
function listMarker(line) {
  const s = stripIndent(line);
  const c = s[0];
  if ((c === '-' || c === '*' || c === '+') && (s[1] === ' ' || s[1] === '\t')) {
    const rest = s.slice(2);
    return isTaskBox(rest) ? null : { ordered: false, number: null, rest };
  }
  let i = 0;
  while (i < s.length && i < 9 && s[i] >= '0' && s[i] <= '9') i++;
  if (i > 0 && (s[i] === '.' || s[i] === ')') && (s[i + 1] === ' ' || s[i + 1] === '\t')) {
    const rest = s.slice(i + 2);
    return isTaskBox(rest) ? null : { ordered: true, number: Number.parseInt(s.slice(0, i), 10), rest };
  }
  return null;
}

/** A line of only dashes (three or more, spaces allowed between): a rule, left out (Dee). */
function isRule(line) {
  let dashes = 0;
  for (const c of line) {
    if (c === '-') dashes++;
    else if (!isSpace(c)) return false;
  }
  return dashes >= 3;
}

/** `{level, text}` when the line is a heading (`#` to `######`, at most 3 spaces before), else null. */
function heading(line) {
  if (indentOf(line) > 3) return null;
  const s = stripIndent(line);
  let n = 0;
  while (n < s.length && s[n] === '#') n++;
  if (n < 1 || n > 6) return null;
  if (n < s.length && !isSpace(s[n])) return null;
  let t = s.slice(n).trim();
  // A closing run of # is not part of the text.
  let e = t.length;
  while (e > 0 && t[e - 1] === '#') e--;
  if (e < t.length && (e === 0 || isSpace(t[e - 1]))) t = t.slice(0, e).trim();
  return { level: n, text: t };
}


/**
 * The tree of a piece: `{plain, source, blocks}`. `source` is the cleaned text; `plain` is true when a limit is passed
 * or the text is malformed, and then the renderer draws `source` as plain text and `blocks` is empty.
 * Blocks: `{type: 'p', lines: Inline[][]}`, `{type: 'h', level, inlines}`, `{type: 'pre', text}`,
 * `{type: 'list', ordered, start, items: [{inlines: Inline[][], lists: List[]}]}`.
 * @param {string} text
 */
export function parseMarkdown(text) {
  const source = cleanForDisplay(text);
  const plain = () => N({ plain: true, source, blocks: [] });
  if (source.length > MAX_CHARS) return plain();
  // A fence is found on the line as the agent wrote it, as Save finds it (fences.mjs); only what is drawn is cleaned.
  // Cleaning keeps every line break, so the raw lines and the cleaned ones pair up.
  const rawLines = String(text ?? '').replace(/\r\n?/g, '\n').split('\n');
  const lines = source.split('\n');
  if (rawLines.length !== lines.length) return plain();
  /** @type {any[]} */
  const blocks = [];
  let para = null; // the open paragraph
  let stack = null; // the open list: [{indent, list, item}], the top level first

  const closeAll = () => { para = null; stack = null; };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > MAX_LINE_CHARS) return plain();
    if (line.trim() === '') { closeAll(); continue; }
    const fence = openingFence(rawLines[i]);
    if (fence) {
      closeAll();
      const body = [];
      i++;
      while (i < lines.length && !closesFence(rawLines[i], fence)) {
        if (lines[i].length > MAX_LINE_CHARS) return plain();
        body.push(cleanForDisplay(insideFence(rawLines[i], fence)));
        i++;
      }
      if (i >= lines.length) return plain(); // no closing fence: malformed (and Save keeps the whole piece)
      blocks.push(N({ type: 'pre', text: body.join('\n') }));
      continue;
    }
    const m = listMarker(line);
    // Under an open list, an indented line that is not an item is more of the item above, as text (a "#" too).
    if (stack && !m && indentOf(line) >= 2) {
      stack[stack.length - 1].item.inlines.push(parseInline(stripIndent(line)));
      continue;
    }
    if (isRule(line)) { closeAll(); continue; }
    const h = heading(line);
    if (h !== null) {
      closeAll();
      blocks.push(N({ type: 'h', level: h.level, inlines: parseInline(h.text) }));
      continue;
    }
    if (m) {
      para = null;
      const indent = indentOf(line);
      const item = N({ inlines: [parseInline(m.rest)], lists: [] });
      const newList = () => N({ type: 'list', ordered: m.ordered, start: m.number, items: [item] });
      if (stack) {
        // Deeper than the item above: a list inside it.
        if (indent > stack[stack.length - 1].indent) {
          if (stack.length >= MAX_LIST_DEPTH) return plain();
          const sub = newList();
          stack[stack.length - 1].item.lists.push(sub);
          stack.push({ indent, list: sub, item });
          continue;
        }
        while (stack.length > 1 && indent < stack[stack.length - 1].indent) stack.pop();
        if (indent > stack[stack.length - 1].indent) { // between two levels: a list inside the item above
          if (stack.length >= MAX_LIST_DEPTH) return plain();
          const sub = newList();
          stack[stack.length - 1].item.lists.push(sub);
          stack.push({ indent, list: sub, item });
          continue;
        }
        const top = stack[stack.length - 1];
        if (top.list.ordered === m.ordered) { top.list.items.push(item); top.item = item; continue; }
        if (stack.length > 1) { top.list.items.push(item); top.item = item; continue; } // mixed markers inside: kept as one list
      }
      // A new list at the top level (or one of another kind).
      const root = newList();
      blocks.push(root);
      stack = [{ indent, list: root, item }];
      continue;
    }
    stack = null;
    if (!para) { para = N({ type: 'p', lines: [] }); blocks.push(para); }
    para.lines.push(parseInline(line));
  }
  return N({ plain: false, source, blocks });
}

// ---------------------------------------------------------------- inlines

/**
 * Inline nodes of one line: `{t: 'text', s}`, `{t: 'strong'|'em', kids}`, `{t: 'code', s}`,
 * `{t: 'link', text, url}`.
 * @param {string} s
 */
export function parseInline(s) {
  // Most lines have nothing to mark up: one scan, no tables.
  if (!/[\\`[*_]|https:\/\//.test(s)) return s === '' ? [] : [N({ t: 'text', s })];
  const next = nextTables(s);
  const out = [];
  inline(s, 0, s.length, 0, next, out);
  return out;
}

/**
 * For each position, where the next delimiter of each kind starts (s.length when none): one backward pass, so every
 * search for a closer is one lookup and the whole line stays one pass per level.
 */
function nextTables(s) {
  const n = s.length;
  const mk = () => new Int32Array(n + 2).fill(n);
  const t = { tick: mk(), close: mk(), paren: mk(), star2: mk(), star1: mk(), und2: mk(), und1: mk() };
  const all = [t.tick, t.close, t.paren, t.star2, t.star1, t.und2, t.und1];
  for (let i = n - 1; i >= 0; i--) {
    for (const a of all) a[i] = a[i + 1];
    const c = s[i];
    if (c === '`') t.tick[i] = i;
    else if (c === ']') t.close[i] = i;
    else if (c === ')') t.paren[i] = i;
    else if (c === '*' || c === '_') {
      const dbl = s[i + 1] === c;
      const single = s[i + 1] !== c && s[i - 1] !== c;
      if (c === '*') { if (dbl) t.star2[i] = i; if (single) t.star1[i] = i; }
      else { if (dbl) t.und2[i] = i; if (single) t.und1[i] = i; }
    }
  }
  return t;
}

function inline(s, from, to, depth, next, out) {
  let buf = '';
  const flush = () => { if (buf) { out.push(N({ t: 'text', s: buf })); buf = ''; } };
  let i = from;
  while (i < to) {
    const c = s[i];
    if (c === '\\' && i + 1 < to && ESCAPABLE.has(s[i + 1])) { buf += s[i + 1]; i += 2; continue; }
    if (c === '`') {
      const j = next.tick[i + 1];
      if (j < to && j > i + 1) { flush(); out.push(N({ t: 'code', s: s.slice(i + 1, j) })); i = j + 1; continue; }
      buf += c; i++; continue;
    }
    if (c === '[' || (c === '!' && s[i + 1] === '[')) {
      const open = c === '!' ? i + 1 : i;
      const close = next.close[open + 1];
      if (close < to && s[close + 1] === '(') {
        let paren = next.paren[close + 2];
        if (paren < to) {
          // Brackets inside the address are kept when they pair up; a space, a "[" or "]", or MAX_URL ends the search,
          // and then the first ")" closes the link.
          const lim = Math.min(to, close + 2 + MAX_URL);
          for (let k = close + 2, d = 0; k < lim && !isSpace(s[k]) && s[k] !== '[' && s[k] !== ']'; k++) {
            if (s[k] === '(') d++;
            else if (s[k] === ')') { if (d === 0) { paren = k; break; } d--; }
          }
          const text = s.slice(open + 1, close);
          const url = s.slice(close + 2, paren).trim();
          flush();
          // An image is never loaded: its alt text only.
          if (c === '!') out.push(N({ t: 'text', s: text }));
          else out.push(N({ t: 'link', text, url }));
          i = paren + 1;
          continue;
        }
      }
      buf += c; i++; continue;
    }
    if (c === 'h' && i + 8 < to && s.startsWith('https://', i) && !isWordChar(s[i - 1])) {
      // A bare https address (Dee): it ends at a space, a quote, an angle bracket or a backtick. Closing punctuation is
      // not part of it, but a ")" that closes a "(" in the address is (a wiki page).
      let j = i + 8;
      let open = 0;
      while (j < to && !isSpace(s[j]) && s[j] !== '<' && s[j] !== '>' && s[j] !== '"' && s[j] !== "'" && s[j] !== '`') {
        if (s[j] === '(') open++; else if (s[j] === ')') open--;
        j++;
      }
      while (j > i + 8 && '.,;:!?)]}*_'.includes(s[j - 1])) {
        if (s[j - 1] === ')') { if (open >= 0) break; open++; }
        j--;
      }
      if (j > i + 8) { flush(); const url = s.slice(i, j); out.push(N({ t: 'link', text: url, url })); i = j; continue; }
    }
    if ((c === '*' || c === '_') && depth < MAX_INLINE_DEPTH) {
      const dbl = s[i + 1] === c;
      const n = dbl ? 2 : 1;
      const after = s[i + n];
      const before = s[i - 1];
      // An opener is followed by a non-space; an underscore inside a word (snake_case) is not one.
      const opens = after !== undefined && !isSpace(after) && after !== c && !(c === '_' && isWordChar(before));
      if (opens) {
        const table = c === '*' ? (dbl ? next.star2 : next.star1) : (dbl ? next.und2 : next.und1);
        const j = table[i + n];
        const closes = j < to && j > i + n && !isSpace(s[j - 1]) && !(c === '_' && isWordChar(s[j + n]));
        if (closes) {
          flush();
          const kids = [];
          inline(s, i + n, j, depth + 1, next, kids); // at most MAX_INLINE_DEPTH deep
          out.push(N({ t: dbl ? 'strong' : 'em', kids }));
          i = j + n;
          continue;
        }
      }
      // Not a pair: the run is text as written.
      buf += dbl ? c + c : c; i += n; continue;
    }
    buf += c; i++;
  }
  flush();
}

// ---------------------------------------------------------------- links

/**
 * The address an <a> may carry, or null. After NFC, the address must begin with the exact bytes "https://" (lowercase
 * ASCII, so no case, entity, space, tab, newline or backslash trick in the scheme passes), hold no space, backslash or
 * control character anywhere, be at most MAX_URL long, and parse with the browser's URL to https with a host and no
 * user name or password. The parsed href is what is set, never text that was entity-decoded (nothing is).
 */
export function safeHref(url) {
  if (typeof url !== 'string') return null;
  const s = url.normalize('NFC');
  if (s.length > MAX_URL || !s.startsWith('https://')) return null;
  for (const ch of s) {
    const code = ch.codePointAt(0);
    if (code <= 0x20 || (code >= 0x7f && code <= 0x9f) || ch === '\\') return null;
  }
  let u;
  try { u = new URL(s); } catch { return null; }
  if (u.protocol !== 'https:' || u.username !== '' || u.password !== '' || u.hostname === '' || u.href.length > MAX_URL) return null;
  return u.href;
}

/** Whether an address written as a link's text shows the site it goes to: plain printable ASCII, and its host as
 *  written is the host the browser reads. */
function showsItsSite(written, href) {
  if (!/^[\x21-\x7e]+$/.test(written)) return false;
  const rest = written.slice(8); // after the scheme (safeHref took only an address that starts with it)
  let end = 0;
  while (end < rest.length && !'/?#'.includes(rest[end])) end++;
  return rest.slice(0, end).toLowerCase() === new URL(href).host;
}

/** The site's name shown after a link (Dee): the host as the browser parsed it (a non-ASCII name stays in its xn--
 *  form), without a leading "www.". */
export function siteOf(href) {
  const h = new URL(href).hostname;
  return h.startsWith('www.') && h.length > 4 ? h.slice(4) : h;
}

// ---------------------------------------------------------------- the DOM

const TOO_MANY = Symbol('too many elements');

/**
 * Draws `tree` into `container`, replacing what was there: the whole tree, or (a limit passed) the whole source as one
 * text node, never part of a tree. Only ALLOWED elements, ATTRS attributes and text nodes.
 * @param {HTMLElement} container @param {{plain: boolean, source: string, blocks: any[]}} tree
 * @returns {{made: number, plain: boolean}} how many elements were made, and whether it was drawn as plain text
 */
export function renderMarkdown(container, tree) {
  const doc = container.ownerDocument;
  const textNode = (s) => doc.createTextNode(s);
  if (tree.plain) { container.replaceChildren(textNode(tree.source)); return { made: 0, plain: true }; }
  let made = 0;
  const wrap = (parent, tag, fill, attrs = []) => {
    if (!ALLOWED.includes(tag)) throw new Error(`not allowed: ${tag}`);
    if (made >= MAX_ELEMENTS) throw TOO_MANY;
    made++;
    const e = doc.createElement(tag);
    for (const [k, v] of attrs) {
      if (!(ATTRS[tag] ?? []).includes(k)) throw new Error(`not allowed: ${tag} ${k}`);
      e.setAttribute(k, v);
    }
    fill(e);
    parent.append(e);
    return e;
  };

  const inlines = (parent, nodes) => {
    for (const n of nodes) {
      if (n.t === 'text') parent.append(textNode(n.s));
      else if (n.t === 'code') wrap(parent, 'code', (e) => e.append(textNode(n.s)));
      else if (n.t === 'strong' || n.t === 'em') wrap(parent, n.t, (e) => inlines(e, n.kids));
      else if (n.t === 'link') {
        const href = safeHref(n.url);
        // Refused: its text, then its address in brackets, both plain and not clickable, so the address always shows (Dee).
        if (!href) { parent.append(textNode(n.text === '' || n.text === n.url ? n.url : `${n.text} (${n.url})`)); continue; }
        const label = n.text === '' ? n.url : n.text;
        wrap(parent, 'a', (e) => e.append(textNode(label)), [['href', href], ['rel', 'noopener noreferrer'], ['target', '_blank']]);
        // After the link, not part of it: its site in grey, unless the text is the address itself (Dee) and shows the
        // real site.
        if (!(label === n.url || label === href) || !showsItsSite(label, href)) {
          parent.append(textNode(' '));
          wrap(parent, 'span', (e) => e.append(textNode(`(${siteOf(href)})`)), [['class', 'link-site']]);
        }
      }
    }
  };
  const linesInto = (parent, lines) => {
    lines.forEach((l, k) => {
      if (k > 0) wrap(parent, 'br', () => {});
      inlines(parent, l);
    });
  };
  const listInto = (parent, l) => { // at most MAX_LIST_DEPTH deep (the parser's limit)
    const ok = l.ordered && Number.isInteger(l.start) && l.start !== 1 && l.start >= 0 && l.start <= MAX_LIST_START;
    wrap(parent, l.ordered ? 'ol' : 'ul', (e) => {
      for (const item of l.items) {
        wrap(e, 'li', (li) => {
          linesInto(li, item.inlines);
          for (const sub of item.lists) listInto(li, sub);
        });
      }
    }, ok ? [['start', String(l.start)]] : []);
  };

  // Built apart from the page, then put in at once: a tree that passes MAX_ELEMENTS is never shown in part.
  const top = [];
  const holder = { append: (...kids) => top.push(...kids) };
  try {
    for (const b of tree.blocks) {
      if (b.type === 'p') wrap(holder, 'p', (e) => linesInto(e, b.lines));
      else if (b.type === 'h') wrap(holder, `h${Math.min(6, Math.max(1, b.level))}`, (e) => inlines(e, b.inlines));
      else if (b.type === 'pre') wrap(holder, 'pre', (e) => wrap(e, 'code', (c) => c.append(textNode(b.text))));
      else if (b.type === 'list') listInto(holder, b);
    }
  } catch (err) {
    if (err !== TOO_MANY) throw err;
    container.replaceChildren(textNode(tree.source));
    return { made: 0, plain: true };
  }
  container.replaceChildren(...top);
  return { made, plain: false };
}
