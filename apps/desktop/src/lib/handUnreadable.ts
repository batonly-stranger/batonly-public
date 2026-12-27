/**
 * C46 (#1447): the line at the top of "In your hand" while the approvals list cannot be read (Dee). It replaces the
 * old Approvals button's "(!)", which comes back nowhere. Not a banner and not a notice: it stands where the waiting
 * cards would, shows the group even when it is otherwise empty, and goes away by itself once the list reads again.
 *
 * It is left out only when it is known that nothing can be waiting: "Ask me before each task" reads off AND the
 * count of waiting cards reads zero (`owner_hand`, from the connector's `skill.list`). A fact that could not be read
 * is `null`, and `null` is never taken as off or as zero.
 */
export const CANT_SHOW_WAITING = "Batonly can't show the cards waiting for your answer right now.";
export const CHECK_AGAIN = "Check again";

/** What `owner_hand` gives: each `null` when it could not be read. */
export type OwnerHand = { askEachTask: boolean | null; cardsWaiting: number | null };

/**
 * Whether the line shows: the list could not be read (`problem`), unless `hand` says for certain that no card can
 * be waiting. `hand` is `null` before it was read.
 */
export function handUnreadable(problem: string | null | undefined, hand: OwnerHand | null): boolean {
  if (!problem) return false;
  const nothingCanWait = hand?.askEachTask === false && hand?.cardsWaiting === 0;
  return !nothingCanWait;
}
