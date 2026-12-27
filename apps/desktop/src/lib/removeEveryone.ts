/**
 * C52 (#1453): "Remove everyone's access", under Settings, Sharing. Every invite link stops and every friend is
 * removed as "Remove" removes one (their cards with the agent stop); the owner's own devices stay
 * (`sharing.remove_all`, `daemon/remove_all.rs`). It narrows, so `main` may do it, after this window's own question.
 * Dee's words only (issue #1453 and her answers of 15 Dec).
 */

export const BUTTON = "Remove everyone's access";
export const LINE = "Ends every friend's access and every invite link not opened yet.";

export const QUESTION = "Remove everyone's access?";
export const QUESTION_TEXT =
  "Every friend loses access now, and every invite link not opened yet stops working. Cards that are with your agent stop. To let someone back in, you send them a new link.";
export const YES = "Remove everyone";
export const CANCEL = "Cancel";
export const BUSY = "Removing…";

export const DONE = "Nobody has access now. To let someone in, copy a new invite link.";
export const FAILED = "Batonly couldn't remove anyone's access. Try again.";
export const PARTLY = "Not everyone was removed. Try again.";

/** What to say after the press: the connector's answer, or null when it failed. */
export function saidAfter(r: { removed: number; remaining: string[] } | null): string {
  if (r === null) return FAILED;
  if (r.remaining.length === 0) return DONE;
  return r.removed > 0 ? PARTLY : FAILED;
}
