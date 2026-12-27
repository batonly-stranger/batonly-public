// Is this browser new enough for the friend's page (C41, #1442)? The oldest browsers the page promises are design note
// part one's, N8 (from C1's check of the browsers' cryptography, #1402): Chrome, Edge and Android Chrome 137, Firefox
// 129, Safari and iOS 17.0. An older browser gets one sentence instead of a broken page.
//
// Two gates, so no script is needed for the oldest browsers:
//   1. CSS (too-old.css): the sentence in index.html shows by itself unless the browser has `:has()` and
//      `contain-intrinsic-size: auto` (every promised browser has both; Safari before 17 lacks the second), so a
//      browser that cannot run the page's modules at all still gets the sentence.
//   2. This check, the first thing the page's script does: what the page itself needs, tried rather than guessed from
//      the browser's name. The device key is an Ed25519 WebCrypto key the page cannot copy (N8): the browser must make
//      one (Chrome 137, Firefox 129, Safari 17). It is made and dropped here; nothing is kept.
// Plain JavaScript, no packages, nothing the page's content policy forbids (test/policy.test.mjs).

import { SAFETY_SETTING } from './strings.mjs';

/** The oldest browser versions the page promises (N8). For the docs and the tests; the check below tries features. */
export const OLDEST = Object.freeze({ chrome: 137, edge: 137, androidChrome: 137, firefox: 129, safari: '17.0', iosSafari: '17.0' });

const FEATURES = Object.freeze([
  // The protocol core (C30) is WebAssembly.
  ['webassembly', (w) => typeof w.WebAssembly?.instantiate === 'function'],
  // The card's hidden face and a card that cannot be changed are `inert` (C35, C36).
  ['inert', (w) => !!w.HTMLElement && 'inert' in w.HTMLElement.prototype],
  // The table's layout: `:has()` (hands.css) and container units (glove.css).
  ['css-has', (w) => w.CSS?.supports?.('selector(:has(a))') === true],
  ['css-container-units', (w) => w.CSS?.supports?.('width', '1cqw') === true],
  // too-old.css's gate: a browser without it shows the sentence by CSS, so it must not draw the page as well.
  ['css-intrinsic-auto', (w) => w.CSS?.supports?.('contain-intrinsic-size', 'auto 1px') === true],
]);

/** How long the key may take. It takes far less than a millisecond; a browser that never answers is not one the page
 *  can work in, and the friend must get the sentence, not a blank page (the CSS has already hidden it). */
export const KEY_CHECK_MS = 5000;

async function ed25519(w, waitMs) {
  const subtle = w.crypto?.subtle;
  if (!subtle || typeof subtle.generateKey !== 'function') return false;
  let timer;
  const late = new Promise((resolve) => { timer = (w.setTimeout ?? setTimeout)(() => resolve('late'), waitMs); });
  try {
    const pair = await Promise.race([subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']), late]);
    return pair !== 'late' && pair?.privateKey?.extractable === false;
  } catch {
    return false;
  } finally {
    (w.clearTimeout ?? clearTimeout)(timer);
  }
}

/**
 * What the browser lacks, by name; empty when the page can run here. A key that is not made within `waitMs` counts as
 * missing.
 * @param {any} [w] the window
 * @param {{waitMs?: number}} [options]
 * @returns {Promise<string[]>}
 */
export async function missingFeatures(w = globalThis, { waitMs = KEY_CHECK_MS } = {}) {
  const missing = [];
  for (const [name, has] of FEATURES) {
    let ok = false;
    try { ok = has(w) === true; } catch { ok = false; }
    if (!ok) missing.push(name);
  }
  if (!(await ed25519(w, waitMs))) missing.push('ed25519');
  return missing;
}

/**
 * Why the page cannot run here: 'old' (a browser older than N8's floor) or 'setting' (a browser new enough, since it
 * makes the Ed25519 key only Chrome 137, Firefox 129 and Safari 17 and later make, with only something a safety
 * setting switches off missing: WebAssembly, which an iPhone in Lockdown Mode turns off). Dee's case (a), 15 Dec.
 * @param {string[]} missing
 * @returns {'old'|'setting'|null}
 */
export function tooOldKind(missing) {
  if (missing.length === 0) return null;
  return missing.every((f) => SETTING_FEATURES.has(f)) ? 'setting' : 'old';
}
const SETTING_FEATURES = new Set(['webassembly']);

/** The attribute on <html> that shows the sentence in a browser that passed the CSS gate but not this check. */
export const TOO_OLD_ATTRIBUTE = 'data-too-old';

/**
 * Run before the page is drawn. True: draw the page. False: the browser is too old; the sentence in index.html is
 * shown (too-old.css) and the page must not be drawn.
 * @param {Document} doc
 * @returns {Promise<boolean>}
 */
export async function browserFits(doc) {
  const missing = await missingFeatures(doc.defaultView ?? globalThis);
  if (missing.length === 0) return true;
  // A browser new enough with a safety setting on gets the sentence that is true for it (text only).
  if (tooOldKind(missing) === 'setting') {
    const p = doc.querySelector?.('.too-old');
    if (p) p.textContent = SAFETY_SETTING;
  }
  doc.documentElement.setAttribute(TOO_OLD_ATTRIBUTE, missing.join(' '));
  return false;
}
