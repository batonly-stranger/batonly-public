/**
 * Dee's words for the owner's lookup switch, "Can look things up online"
 * (C27, #1428; Dee's final words of 15 Dec). One place: C44's screen shows
 * them, and no build shows the switch until C27 is closed with SECURITY:
 * READY. Codes, not words, come from the connector (ui-contract.md §
 * "Lookups paused"): `skill.list`'s `lookups.paused`.
 */

/** A pause for the whole computer, as `skill.list` names it. */
export type LookupPause = "vpn" | "offline" | "cannot_check";

/** The grey line under the switch while lookups are paused; it replaces the switch's usual line. */
export const LOOKUPS_PAUSED_LINE: Readonly<Record<LookupPause, string>> = Object.freeze({
  // A full-tunnel VPN, a tunnel, an exit node, or a route over the whole internet the code cannot tell from one.
  vpn: "Paused while your VPN carries all of this computer's traffic. To use lookups, turn on split tunneling in your VPN, or turn the VPN off.",
  // No network or no route at all (Mac, Windows and Linux alike).
  offline: "Paused while this computer is offline.",
  // Anything left, such as the system's route command failing.
  cannot_check:
    "Paused because Batonly can't check where web pages lead on this network right now. It tries again by itself.",
});

/**
 * The grey line for `skill.list`'s `lookups`: `null` when the switch is off
 * or lookups are not paused (the switch's usual line stays). A code this
 * app does not know reads as the "any other cause" line. No button, no link.
 */
export function lookupsPausedLine(lookups: { on?: unknown; paused?: unknown } | null | undefined): string | null {
  if (lookups?.on !== true) return null;
  const p = lookups.paused;
  if (typeof p !== "string" || p === "") return null;
  return Object.hasOwn(LOOKUPS_PAUSED_LINE, p)
    ? LOOKUPS_PAUSED_LINE[p as LookupPause]
    : LOOKUPS_PAUSED_LINE.cannot_check;
}

/** One question: its title, its text and its two buttons. */
export interface LookupsQuestion {
  readonly question: string;
  readonly text: string;
  readonly turnOn: string;
  readonly cancel: string;
}

/**
 * The question before `sharing.lookups_on`, shown ONLY when an owner who
 * turned lookups off turns them on again (never on a first share or at app
 * start; turning lookups off asks nothing). Nothing follows a press;
 * "Cancel" leaves the switch off. With a search key (C63) the second.
 */
export const LOOKUPS_ON_QUESTION: Readonly<{ withoutSearch: LookupsQuestion; withSearch: LookupsQuestion }> =
  Object.freeze({
    withoutSearch: Object.freeze({
      question: "Let friends' cards open web pages?",
      text: "Your agent will open public web pages when a friend's card needs them. Batonly refuses addresses on this computer and your home network.",
      turnOn: "Turn on",
      cancel: "Cancel",
    }),
    withSearch: Object.freeze({
      question: "Let friends' cards look things up online?",
      text: "Your agent will search the web and open public pages when a friend's card needs them. Batonly refuses addresses on this computer and your home network.",
      turnOn: "Turn on",
      cancel: "Cancel",
    }),
  });
