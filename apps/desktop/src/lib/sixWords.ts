// "Always check new people with six words" (C15, #1416; N2, N10 § 2.3). Words a person reads come from Dee.

/** The switch's label (the issue's title, from the design; Dee's count of 13 Dec: "the six-words switch in Settings"). */
export const SIX_WORDS_SWITCH = "Always check new people with six words";

/**
 * The switch's one description, always under it, on or off, so the owner reads it before turning it on (Dee, 15 Dec,
 * C44 part 3b). There is no warning box and no question on turning it on. People already in stay in: turning it on
 * stops invite links only (`invite.six_words_on`, `Withdrawal::LinkOnly`).
 */
export const SIX_WORDS_DESCRIPTION =
  "With this on, invite links stop working. A new person can get in only with the Batonly app, by comparing six words with you.";

/** Under the switch after a turn-on that failed, while it still reads off (Dee, 15 Dec). */
export const SIX_WORDS_NOT_TURNED_ON = "Batonly couldn't turn this on, so new people still get in without the six words. Try again.";

/** Under the switch after a turn-off that failed, while it still reads on (Dee, 15 Dec). */
export const SIX_WORDS_NOT_TURNED_OFF = "Batonly couldn't turn this off, so new people are still checked with six words. Try again.";

/**
 * The line under the switch after a press that failed, from what was wanted and what the switch reads after it: only
 * when the switch reads the other way. A failed turn-on that reads on (a file that can't be read counts as on) has none.
 */
export function failedPressLine(wanted: boolean, reads: boolean | null): string | null {
  if (wanted && reads === false) return SIX_WORDS_NOT_TURNED_ON;
  if (!wanted && reads === true) return SIX_WORDS_NOT_TURNED_OFF;
  return null;
}

/**
 * Where a copied link would be confirmed, when `invite.make` is refused because the switch came on while the link was
 * being made (`invite.six_words_on`; Dee, 15 Dec). C44 part 2's "Copy invite link" (`OfferCopy`) says it.
 */
export const NO_LINK_COPIED_SIX_WORDS_ON = 'No link was copied, because "Always check new people with six words" is on.';
