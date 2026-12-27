/**
 * "Ask me before each task" (C23, N24): the line under the switch that tells
 * the owner, before they turn it off, how many cards still wait in their
 * hand. Turning it off starts none of them. The number is `cards_waiting`
 * from the connector's `skill.list`, `null` when the connector could not
 * read it. The switch's screen is C44's.
 *
 * Dee's words: "1 card still waits for you." for one card; from two up,
 * "2 cards still wait for you." with the real number. No card waiting, or a
 * count that could not be read: no line.
 */
export const ONE_CARD_STILL_WAITS = "1 card still waits for you.";

export function stillWaitLine(cardsWaiting: number | null | undefined): string | null {
  if (typeof cardsWaiting !== "number" || !Number.isInteger(cardsWaiting) || cardsWaiting < 1) return null;
  if (cardsWaiting === 1) return ONE_CARD_STILL_WAITS;
  return `${cardsWaiting} cards still wait for you.`;
}
