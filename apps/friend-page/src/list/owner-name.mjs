// The owner's name as the friend's page shows it (C33, #1434; Dee via C44, 15 Dec). A name read from the owner's
// computer can be up to 64 characters (the link's `name`, pairing-payload.schema.json); the name the owner types in
// the app takes at most 30. On a phone the name stands in the agent's title, the pass button, the glove tags and the
// slips, so a longer one is shortened with an ellipsis. For display only: every check, and what the page keeps,
// uses the name as received.
//
// Every place of the page that shows the owner's name takes it through `displayName` (list, card, piece, glove and
// Forget words). The CSS (list.css) also lets any word break where it must, so no name breaks the layout.

/** The longest name shown whole: the app's own field for the name takes 30 characters (C44). */
export const NAME_SHOWN_MAX = 30;
const ELLIPSIS = '…';

/** User-perceived characters, so an emoji or an accented letter is never cut in half. */
function graphemes(text) {
  const Seg = globalThis.Intl?.Segmenter;
  if (Seg) return Array.from(new Seg(undefined, { granularity: 'grapheme' }).segment(text), (s) => s.segment);
  return Array.from(text); // code points, never half a surrogate pair
}

/**
 * The name to show: trimmed; null when there is none (the page then says "your friend"); a name over
 * NAME_SHOWN_MAX characters cut to NAME_SHOWN_MAX - 1 and an ellipsis.
 * @param {unknown} name
 * @returns {string|null}
 */
export function displayName(name) {
  if (typeof name !== 'string') return null;
  const t = name.trim();
  if (t === '') return null;
  const g = graphemes(t);
  if (g.length <= NAME_SHOWN_MAX) return t;
  return g.slice(0, NAME_SHOWN_MAX - 1).join('').trimEnd() + ELLIPSIS;
}
