// Knowing a card is back while the page is open (C43, #1444; design note N26). While the page is open in a tab the
// friend is not looking at, the tab's title says that a card is back; it goes when the friend looks at the tab again.
//
// Only the title changes: no notification permission is asked for (no `Notification`), no service worker, no push, no
// sound, and nothing is sent. A closed page does nothing, since this code does not run. The title is text set through
// `document.title`, and it never holds the card, the owner's name or the agent's words.
//
// "Back" is a task that was with the agent or the owner (`working`, `awaiting_owner`) and is with the friend again as
// a finished card, one question or a card not done (`done`, `question`, `not_done`), told by a `task` message. A reload's
// `tasks` answer only records where each task is: a card that was back before the page opened is not news.
//
// The words are Dee's (15 Dec): "Back with you · Batonly", the news first because a narrow tab cuts the end off; no
// owner name; the same for done, one question and not done, and for two cards or more, with no number. Were the constant
// empty, the title would be left alone.

export const OPEN_WORDS = Object.freeze([]);
export const OPEN_TAB_TITLE = 'Back with you · Batonly';

const AWAY = new Set(['working', 'awaiting_owner']);
const BACK = new Set(['done', 'question', 'not_done']);

/**
 * @param {Document} doc
 * @param {{title?: string}} [o]  tests only: `title` in place of OPEN_TAB_TITLE
 */
export function createTabTitle(doc, o = {}) {
  const title = o.title ?? OPEN_TAB_TITLE;
  const states = new Map(); // task ID -> its last state
  let original = null; // the page's own title while ours shows
  const hidden = () => doc.visibilityState === 'hidden';

  function restore() {
    if (original === null) return;
    doc.title = original;
    original = null;
  }
  const onVisible = () => { if (!hidden()) restore(); };
  doc.addEventListener('visibilitychange', onVisible);

  function show() {
    if (title === '' || !hidden()) return;
    if (original === null) original = doc.title;
    doc.title = title;
  }

  return {
    /** What the channel said (`task` or `tasks`). */
    hear(msg) {
      if (msg?.type === 'tasks') {
        for (const t of msg.tasks ?? []) if (t && typeof t.id === 'string') states.set(t.id, t.state);
        return;
      }
      const t = msg?.type === 'task' ? msg.task : null;
      if (!t || typeof t.id !== 'string') return;
      const before = states.get(t.id);
      states.set(t.id, t.state);
      if (BACK.has(t.state) && AWAY.has(before)) show();
    },
    stop() {
      doc.removeEventListener('visibilitychange', onVisible);
      restore();
    },
  };
}
