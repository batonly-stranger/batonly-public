// The "Sharing at work?" card (#630, U-9): a quiet line on the Peers screen, shown once, to someone who shares with
// several people or from a second device. Pure helpers, tested in teamsCard.test.ts. The words are the reviewed ones.
// Nothing about the trigger leaves this computer: the flag is kept locally (lib/kept.ts), and "See Teams" opens a fixed
// page with nothing of the app's in it (`open_teams_page`).

import type { PeerView } from "./types";

export const TEAMS_TITLE = "Sharing at work?";
export const TEAMS_BODY = "Teams adds shared policies, one bill and an admin view.";
export const TEAMS_LINK = "See Teams";
export const TEAMS_NOT_NOW = "Not now";

/** The card shows from this many paired people. */
export const TEAMS_PEOPLE_AT = 5;

/**
 * The people this computer is paired with: devices whose pair stands (`paired`; not one that is unverified, or only a
 * notice that the other device unpaired) and that the user did not mark as their own. This is paired people, not
 * active grants: the app has no grants-issued data until the control API (#387), so the count is a lower bound of
 * the people shared with, and someone paired may hold no grant.
 */
export function pairedPeople(peers: Pick<PeerView, "status" | "own_device">[]): number {
  return peers.filter((p) => p.status === "paired" && !p.own_device).length;
}

/**
 * Whether the card's trigger holds: `TEAMS_PEOPLE_AT` paired people or more, or a second device of the user's own
 * account shown (a paired device they marked as their own, `own_device`). Whether it was dismissed is separate.
 */
export function teamsCardWanted(peers: Pick<PeerView, "status" | "own_device">[]): boolean {
  return pairedPeople(peers) >= TEAMS_PEOPLE_AT || peers.some((p) => p.status === "paired" && p.own_device === true);
}
