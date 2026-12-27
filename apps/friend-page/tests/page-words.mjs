// The two checks of C55 (#1456) on every text the friend's page shows. Pure: no browser, no Playwright, so the
// checks have tests of their own (page-words.test.mjs) and the browser test (browser-joined.mjs) only feeds them text.
//
//   deviceCodesIn(text, codes)   the device code of either side must not appear in the text
//   lettersForPeople(text)       a letter must not stand for a person ("Waiting for B")
//
// The letter rule is Bob's of 13 Dec (Dee's Approvals screens; Sam: "Yes, add them"), as the issue words it:
//   - "B" standing alone as a word, anywhere;
//   - "A" standing alone where it cannot be the word "a": at the end of a sentence or line, before punctuation, before
//     "'s", or in the known phrases "for A", "to A" and "A's";
//   - plain English such as "A card ..." is allowed.
// The rest is left to the check by eye (C56). Nothing here is shown to anyone: these are test words, not the page's.

// A letter is a word's edge unless a letter, digit or underscore touches it. Hyphenated and apostrophed neighbours
// count as touching words only for B's own "'s" case below, so "Plan B" and "B's" are both caught.
const EDGE_BEFORE = String.raw`(?<![\p{L}\p{N}_])`;
const EDGE_AFTER = String.raw`(?![\p{L}\p{N}_])`;
const QUOTES = String.raw`'’`;

/** `B` alone as a word, wherever it stands. */
const B_ALONE = new RegExp(`${EDGE_BEFORE}B${EDGE_AFTER}`, 'u');

/**
 * `A` alone where it cannot be the word "a": ends a line or sentence, comes before punctuation, before "'s", or is
 * named by one of the builders' known phrases. A line's end is `$` with the `m` flag, so `innerText` and a snapshot
 * (one line per node) are read line by line.
 */
const A_AS_PERSON = new RegExp(
  [
    `${EDGE_BEFORE}A(?=[^\\S\\r\\n]*$)`,
    `${EDGE_BEFORE}A(?=[.,;:!?)\\]}"“”…—–])`,
    `${EDGE_BEFORE}A(?=[${QUOTES}]s${EDGE_AFTER})`,
    String.raw`(?<![\p{L}\p{N}_])(?:[Ff][Oo][Rr]|[Tt][Oo])[^\S\r\n]+A${EDGE_AFTER}`,
  ].join('|'),
  'mu',
);

/** @param {string} text @returns {string[]} what was found, each as a short quote with its place */
export function lettersForPeople(text) {
  const found = [];
  const show = (m) => JSON.stringify(text.slice(Math.max(0, m.index - 12), m.index + m[0].length + 12));
  for (const re of [new RegExp(B_ALONE.source, 'gu'), new RegExp(A_AS_PERSON.source, 'gmu')]) {
    for (const m of text.matchAll(re)) found.push(show(m));
  }
  return found;
}

/**
 * @param {string} text
 * @param {string[]} codes the device codes of both sides (the friend's own and the owner's), as the page holds them
 * @returns {string[]} the codes found in the text
 */
export function deviceCodesIn(text, codes) {
  const lower = text.toLowerCase();
  return codes.filter((c) => typeof c === 'string' && c.length >= 4 && lower.includes(c.toLowerCase()));
}

/**
 * The checks over one text a page shows; empty when it is clean.
 * @param {string} where which screen and which kind of text, for the failure line
 * @param {string} text @param {string[]} codes
 * @returns {string[]}
 */
export function problemsIn(where, text, codes) {
  return [
    ...deviceCodesIn(text, codes).map((c) => `${where}: a device code is shown (${c.slice(0, 4)}...)`),
    // The quote around a letter must not carry a code into the failure line.
    ...lettersForPeople(text).map((q) => `${where}: a letter stands for a person: ${codes.reduce((t, c) => (typeof c === 'string' && c.length >= 4 ? t.split(c).join('...') : t), q)}`),
  ];
}
