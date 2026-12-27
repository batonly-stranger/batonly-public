// The link and the list of cards (C33, #1434): every fixed value of this folder, in one named place.

/** The records this folder keeps in the page's store (key/store.mjs, one object store). Forget wipes them with the
 *  rest. Neither holds a key. */
export const LIST_RECORD = Object.freeze({
  // The invite link's payload, secret included (N9): kept so a closed page still gets in later (N5), and for "Use it
  // here" and a retry after `agent_busy` (N3, C39). Deleted when the link runs out, at a start or while the page
  // runs (page.mjs), whether or not the friend got in, and at a final refusal (C39: every ending but `agent_busy` and
  // `replaced`); the first card passed is to delete it too (C36, not built yet).
  link: 'invite-link',
  // The list of cards as last received, with the owner's device ID and name, so a friend who is in sees the list
  // while the owner's agent is off (N9).
  kept: 'list-kept',
});

/** With no answer from the owner's computer in this long, the page says the agent is off (N5: "It knows the agent
 *  is off because nothing comes back"). The answer itself replaces the sentence whenever it comes. */
export const OFF_AFTER_MS = 4_000;

/** The same wait for a page still JOINING: it has asked to join and no answer or card has come, and the owner's
 *  computer may be making its copy, which takes 20 to 60 s (C96, #1811). Until then the page says it is connecting.
 *  A page that already holds cards keeps OFF_AFTER_MS. */
export const JOINING_OFF_AFTER_MS = 90_000;

/** How often the times of "Your cards" ("12 minutes ago") are drawn again while it shows (C39). */
export const MINUTE_MS = 60_000;

/** invite.md § Values: a link lives at most `invite_lifetime` (24 hours), and clocks may differ by `clock_slack` (5
 *  minutes). A link whose `expires_at` is further ahead than both by the page's clock was not made by an owner's
 *  computer: the page does not wait on it. */
export const LINK_MAX_LIFETIME_MS = 24 * 60 * 60 * 1000 + 5 * 60 * 1000;

/**
 * Where "Terms" goes: the friend's terms, a page of the page's own origin (Steerer, 15 Dec; C75 builds it). Relative,
 * so it names no other address. It opens in a new tab, so the friend keeps the page (Sam, 13 Dec).
 */
export const TERMS_PATH = '/terms';

/**
 * How long the page waits for the list once the owner's computer has answered (#861). The cards come in the same
 * message as that answer, so a few seconds without them means the page could not read what came: the friend is told,
 * not left with an empty page.
 */
export const CARDS_LATE_MS = 8000;
