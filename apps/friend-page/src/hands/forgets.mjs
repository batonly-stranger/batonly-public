// Safari deletes a site's data after 7 days without a visit (ITP), and with it this browser's keys: the friend would
// need a new link (phase2d-note-part1.md, "Safari on iPhone deletes a site's data after 7 days"). So on Safari only,
// after the first piece, the back of the card says so once, with no button, and never again (C39, #1440; Dee's
// words, hands/strings.mjs `forgets`).
//
// "Once" is kept in the page's store, next to the terms' date (`terms-agree.mjs`): "Forget this browser" deletes the
// whole store, and Safari's own clearing deletes it too, so a browser that lost its data is told again.

/** The record in the page's store (key/store.mjs): {told: true}. */
export const FORGETS_RECORD = 'forgets-told';

// Other browsers on Apple's devices say `Safari/` too: each names itself with its own token.
const NOT_SAFARI = /\b(CriOS|FxiOS|EdgiOS|EdgA|Edg|OPiOS|OPR|OPT|YaBrowser|GSA|DuckDuckGo|Ddg|Chrome|Chromium|Firefox|SamsungBrowser|Android)\//;

/**
 * Safari itself: `Version/… Safari/` from Apple's WebKit, and no other browser's token. An in-app view (no `Safari/`)
 * and every other browser are not Safari, and are not told.
 * @param {{userAgent?: string}} [nav]
 */
export function isSafari(nav = globalThis.navigator ?? {}) {
  const ua = typeof nav.userAgent === 'string' ? nav.userAgent : '';
  return /\bAppleWebKit\//.test(ua) && /\bVersion\/[\d.]+\b/.test(ua) && /\bSafari\//.test(ua) && !NOT_SAFARI.test(ua);
}

/** Whether this browser was told already. A store that cannot be read: told (nothing is said twice by mistake). */
export async function readForgetsTold(store) {
  if (!store) return true;
  try {
    const r = await store.get(FORGETS_RECORD);
    return r?.told === true;
  } catch {
    return true;
  }
}

/** The line was shown: keep that, so it never shows again in this browser. */
export async function recordForgetsTold(store) {
  if (!store) return false;
  try {
    await store.put({ [FORGETS_RECORD]: { told: true } });
    return true;
  } catch {
    return false;
  }
}
