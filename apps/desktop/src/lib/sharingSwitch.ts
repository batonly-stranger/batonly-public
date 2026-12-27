/**
 * C52 (#1453): the one sharing switch, in Settings, Sharing and on "My agent" (`SharingSwitch.svelte`). A state line
 * and one button, not a toggle. Every word is Dee's (15 Dec).
 *
 * - On: the line, a sentence on what turning off does, and "Turn sharing off" (no question: it only narrows).
 * - Off: the line and "Turn sharing on", which opens today's "Turn sharing on" screen (its checks, its subscription
 *   warning and its system question), or the `sharing` window where turning on would set sharing up again.
 * - Not working (switched on and not running, or a state that can't be read): the line, the C50 cause and fix, and a
 *   quiet "Turn sharing off".
 * - Linux: turning off asks first ("Turn sharing off?"), since turning on again is done in a terminal; while off, the
 *   line says so and links the guide, with no button.
 */
import { OFF_LINE, LINUX_LINK, TURN_ON } from "./myAgent";

export { OFF_LINE, TURN_ON };

export const ON_LINE = "Sharing is on.";
/**
 * C106 (Petra, #1853; Tess, Mac, 17 Dec): while the connector is starting (waiting on the keychain prompt, say), the
 * tray's words ("Sharing is starting", `crates/batonly-sharing-icon`); "on" only once it runs.
 */
export const STARTING_LINE = "Sharing is starting.";
export const ON_TEXT = "Turning it off keeps everything set up. Cards that are with your agent stop.";
/** C44 part 2 (Dee, 16 Dec, row 2): in Settings only, first of the three, what the offer screen promised. */
export const ON_STAYS = "It stays on while Batonly's window is closed and after you restart the computer.";
/** C44 part 2 (Dee, row 6): a turn-off that didn't go through; the second way only where the take-off row is offered. */
export const OFF_FAILED = "Batonly couldn't turn sharing off. Try again.";
export const OFF_FAILED_TAKE_OFF = "Batonly couldn't turn sharing off. Try again, or choose “Take sharing off this computer”.";
/** C44 part 2 (Dee, row 7): a turn-on that didn't open, only where the failure box has no words for the cause. */
export const ON_FAILED = "Batonly couldn't turn sharing on. Try again.";
export const TURN_OFF = "Turn sharing off";
export const NOT_WORKING_LINE = "Sharing isn't working.";
export const TURNING_OFF = "Turning off…";
/** Today's "Turn sharing on" screen says it while it turns sharing on (`AGAIN_WORDS.working`). */
export const TURNING_ON = "Turning on…";

/** Linux, while off: turning on is done in a terminal. */
export const LINUX_OFF_LINE = "Sharing is off. To turn it on, use a terminal.";
export const LINUX_GUIDE_LINK = LINUX_LINK;

/** Linux: the question before turning off. "the guide" is the link in the sentence. */
export const LINUX_OFF_QUESTION = {
  title: "Turn sharing off?",
  before: "To turn it on again, use a terminal; ",
  link: "the guide",
  after: " says how.",
  yes: "Turn off",
  no: "Cancel",
} as const;

/** The removal, last in the Sharing part and quiet (Dee, 15 Dec; it was "Stop sharing and remove…"). */
export const TAKE_OFF_LINE =
  "Turns sharing off and removes what Batonly set up to run it. Your friends keep their access and can pass cards again when you turn sharing back on.";
export const TAKE_OFF_BUTTON = "Take sharing off this computer…";
