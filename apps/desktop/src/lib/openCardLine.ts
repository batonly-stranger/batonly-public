// C46 (#1447, Should): when "Open" on a card in "In your hand" can't open the card's box, one plain line under that
// card says why and what to do, never nothing. Dee's final words of 17 Dec (#1447), word for word: each case asks for a
// different step. The line shows in the grey of the other state lines and goes at the next press of Open.
// `card_box_open` (card_box.rs `open_for`) refuses with one of the codes below. Tested in openCardLine.test.ts and
// openCardLine.svelte.test.ts.

import { asRefusal } from "./approval";
import type { SharingReading } from "./shareFlow";

/** Not running, with sharing switched off (Mac, Windows): My agent shows "Turn sharing on". */
export const OPEN_OFF = "Sharing is off, so this card can't open. Turn sharing on, then press Open again.";
/** Not running, with sharing switched off on Linux: My agent says to turn it on in a terminal. */
export const OPEN_OFF_LINUX = "Sharing is off, so this card can't open. Turn it on in a terminal, then press Open again.";
/** Not running while sharing is switched on: My agent shows "Sharing isn't working." with a box above the cards. */
export const OPEN_NOT_WORKING = "Sharing isn't working, so this card can't open. Do what the box above says, then press Open again.";
/** A press of the open box is on its way (`busy`). */
export const OPEN_BUSY = "Batonly is busy with another step. Wait a moment, then press Open again.";
/** The card no longer waits, for any reason: its time ran out, the friend took it back, or it was decided (`unknown_task`). */
export const OPEN_GONE = "This card isn't waiting any more, so it can't be opened.";
/**
 * The box's window could not be made (`window_failed`), and any other refusal. Quitting Batonly doesn't stop sharing
 * (PR 1868; `ON_STAYS`), so the quit clause holds. `no_connector` comes here too: a card is in "In your hand" only
 * where sharing is set up, so it answers only for the moment between sharing being taken off this computer and the
 * next read of the list (Dee: no line of its own).
 */
export const OPEN_FAILED =
  "Batonly couldn't open this card. Press Open again, and if it keeps happening, quit Batonly and open it again.";

/** Whether the refusal is "sharing isn't running", whose line depends on what My agent shows. */
export function needsSharingState(e: unknown): boolean {
  return asRefusal(e).code === "connector_not_running";
}

/**
 * The line for a refused Open. `sharing` is the reading My agent's switch is drawn from (`sharingState` of
 * `connector_state`; null when it can't be read or told), read after a `connector_not_running`: "off" is the switched
 * off line, anything else the switch's "Sharing isn't working." box, which is above the cards.
 */
export function openCardLine(e: unknown, sharing: { reading: SharingReading | null; linux: boolean } | null = null): string {
  switch (asRefusal(e).code) {
    case "connector_not_running":
      if (sharing?.reading === "off") return sharing.linux ? OPEN_OFF_LINUX : OPEN_OFF;
      return OPEN_NOT_WORKING;
    case "busy":
      return OPEN_BUSY;
    case "unknown_task":
      return OPEN_GONE;
    default:
      return OPEN_FAILED;
  }
}
