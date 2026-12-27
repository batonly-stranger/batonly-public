// Where the friend's tasks are, as the owner's computer last told it, for the page (shell.mjs) and the owner's app
// (apps/desktop/src/lib/friendPage.ts): by task ID, and the newest task of each card (by `since`, whatever order the
// answers come in; with no `since`, or an equal one, the later answer). A card the friend started again ("Start another
// card") has more than one task. One card is in flight at a time: "Start another card" is offered only while no in-flight
// task has a row in "Your cards" (Dee, 21 Dec); an old task the friend cannot see never blocks it.

const IN_FLIGHT = new Set(['working', 'awaiting_owner', 'waiting', 'question']);

export function createTaskBook() {
  const byId = new Map();
  const latest = new Map();
  const at = (t) => {
    const n = Date.parse(t?.since ?? '');
    return Number.isFinite(n) ? n : null;
  };
  return {
    remember(t) {
      if (!t || typeof t.id !== 'string') return;
      byId.set(t.id, t);
      const old = latest.get(t.cardId);
      const a = at(old);
      const b = at(t);
      if (!old || old.id === t.id || a === null || b === null || b >= a) latest.set(t.cardId, t);
    },
    /** A task by its own ID. */
    task: (id) => byId.get(id),
    /** The newest task of a card. */
    latestOf: (cardId) => latest.get(cardId),
    /**
     * True while no card the friend can see waits: not with the agent, not with the owner, not still with the friend,
     * not a question. `isShown(task)` says whether the friend sees that task ("Your cards" has a row for it); a task
     * that is not shown (an old one, one of a card the owner no longer offers) never blocks.
     */
    canStartAnother: (isShown = () => true) => ![...byId.values()].some((t) => IN_FLIGHT.has(t?.state) && isShown(t)),
  };
}
