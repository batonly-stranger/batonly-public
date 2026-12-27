// The Hermes program the person chooses (#1342, PR B): the setup's list, the file window, Settings, and the line for a
// setup that already shares. Every line here is derived from the state now (the pattern of approvalsWindow.ts): the
// saved program's last check and whether sharing runs. Nothing is stored about what was shown before, so a line goes
// away by itself once its cause is gone. No text names a command, a file of ours, the connector or the service.

import type { ConnectorState, HermesSetResult, SavedHermes } from "./api";
import { START_SHARING } from "./approval";
import { ownCause } from "./failureWords";
import { verdictWords, type ShareVerdict } from "./shareSetup";

/** The button that opens the system's file window. */
export const CHOOSE_BUTTON = "Choose the Hermes program…";
/** Under the button on the setup screen. */
export const CHOOSE_HINT = "If your Hermes is not in the list, choose it here.";
/** Above the list when more than one is here. */
export const SEVERAL_FOUND = "More than one Hermes is here. Pick the one to share.";
/** While a chosen program is checked. */
export const CHECKING = "Checking this program…";
/** Settings: the line's label, and what it says when no program is saved. */
export const SETTINGS_LABEL = "Hermes program";
export const SETTINGS_NONE = "The Hermes that Batonly finds on this computer";

/** A row's folder line: shown whole (it wraps; it is never cut in the middle). */
export function folderLine(folder: string): string {
  return `In ${folder}`;
}

/**
 * The way to start sharing again, named as the app names it: where the app can share (`turnOn`, `canShareFromHere`), its
 * main window's "My agent" shows "Turn sharing on" for a setup that is stopped (C44 part 3a); elsewhere the
 * app has no such control and says the way on in words (as the approvals window does, `START_SHARING`).
 */
export function wayOn(turnOn: boolean): string {
  return turnOn ? "To try again, open “My agent” and choose “Turn sharing on”." : START_SHARING;
}

/** What a change of the saved program did (`turnOn`: as in [`wayOn`]). */
export function savedText(r: HermesSetResult, turnOn: boolean): string | null {
  switch (r.saved) {
    case "restarted":
      return "Saved. Sharing starts again with this program.";
    case "next_start":
      return "Saved. Batonly uses this program the next time sharing starts.";
    case "not_restarted":
      return `Saved, but sharing didn't start again. ${wayOn(turnOn)}`;
    default:
      return null;
  }
}

/** The words for a refusal of a choice, by its code. */
export function chooseErrorText(code: string): string {
  switch (code) {
    case "share_hermes_not_usable":
      return "Batonly can't use this file. Choose the Hermes program itself.";
    case "share_hermes_settings_changed":
      return "Batonly couldn't save this choice because its sharing settings changed at the same moment. Choose the program again.";
    case "share_hermes_settings_unreadable":
      return "Batonly couldn't save this choice: its sharing settings can't be read. If it keeps happening, copy the details for whoever helps you.";
    case "share_hermes_write_failed":
      return "Batonly couldn't save this choice. If it keeps happening, copy the details for whoever helps you.";
    case "share_hermes_changed":
      return "This Hermes program changed after it was checked. Choose it again.";
    case "share_hermes_busy":
      return "Batonly is still checking a Hermes program. Try again in a moment.";
    case "dialog_open":
      return "Nothing was changed, because another question is still open on your screen. Answer it first, then choose again.";
    default:
      return ownCause(code) ?? "Batonly couldn't use this Hermes program. Try again.";
  }
}

/** Where these lines are shown there is no "Look again" (that is the setup screen's search), only "Choose the Hermes program…". */
const MOVE_IT = "Install Hermes in a folder inside your own user folder, then choose it here.";

/** What to do about a program that can't be shared, said where the way out is choosing a program. */
export function chooseHint(verdict: ShareVerdict): string | null {
  switch (verdict) {
    case "not_supported":
      return "Batonly works only with the Hermes version it has checked, and this one is different. Install that version (the beta notes name it), then choose it here.";
    case "unknown":
      return "Install the Hermes version named in the beta notes, then choose it here.";
    case "not_allowed_anyone":
    case "not_allowed_other_account":
    case "not_allowed_cannot_tell":
      return MOVE_IT;
    case "not_allowed_unfinished":
      return "Choose it again in a moment.";
    case "not_checked":
      return "Choose it again.";
    default:
      return null;
  }
}

/** The line about a chosen program that can't be shared: today's words for its verdict, and what to do. */
export function checkedLines(verdict: ShareVerdict): { words: string; hint: string | null } {
  return { words: verdictWords(verdict), hint: chooseHint(verdict) };
}

/** Whether the app's state says sharing is stopped (installed and not running; switched off says nothing here). */
export function sharingStopped(c: ConnectorState | null): boolean {
  return c !== null && c.state === "installed_stopped";
}

/**
 * C49: sharing is not set up on this computer (never, or stopped and removed). Nothing about the agent program is
 * said then: a line about the program a start uses would be about a start that no longer comes (Tess saw "The
 * OpenClaw program ... is no longer there" after stopping and removing sharing).
 */
export function sharingRemoved(c: ConnectorState | null): boolean {
  return c !== null && (c.state === "not_set_up" || c.state === "no_service" || c.state === "not_installed");
}

/** The line for a setup that already shares, and whether it offers the button. */
export interface SavedLine {
  text: string;
  choose: boolean;
  /** A refusal (sharing stops) rather than a warning. */
  refused: boolean;
}

/**
 * The line about the program a start USES (the one chosen, else the one the sharing part finds on its own PATH), from
 * its check now and the connector's state now. `null` before the first answer, when there is none, and when all is
 * well. "chosen earlier" only for a program the person chose.
 */
export function savedLine(saved: SavedHermes | null, connector: ConnectorState | null, turnOn: boolean): SavedLine | null {
  if (saved === null || sharingRemoved(connector)) return null;
  const which = saved.chosen ? "The Hermes program chosen earlier" : "Your Hermes program";
  if (saved.gone) {
    return { text: `${which} is no longer there. Choose it again.`, choose: true, refused: true };
  }
  const stopped = sharingStopped(connector);
  // While sharing still runs, "won't run this program" is not true: it runs. Say what the next start does. When it is
  // stopped, the cause is not known here (a crash, an update): say what a start does, never why it stopped.
  const refused = (text: string, choose = true): SavedLine => ({ text, choose, refused: true });
  switch (saved.verdict) {
    case "not_allowed_anyone":
      return refused(
        stopped
          ? `Batonly won't start sharing: anyone using this computer can change your Hermes program or its folder. ${MOVE_IT}`
          : `Anyone using this computer can change your Hermes program or its folder, so Batonly won't start sharing with it again. ${MOVE_IT}`,
      );
    case "not_allowed_other_account":
      return refused(
        stopped
          ? `Batonly won't start sharing: your Hermes program belongs to another account on this computer. ${MOVE_IT}`
          : `Your Hermes program belongs to another account on this computer, so Batonly won't start sharing with it again. ${MOVE_IT}`,
      );
    case "not_allowed_cannot_tell":
      return refused(
        stopped
          ? `Batonly won't start sharing: it can't tell who else can change your Hermes program. ${MOVE_IT}`
          : `Batonly can't tell who else can change your Hermes program, so it won't start sharing with it again. ${MOVE_IT}`,
      );
    case "not_allowed_unfinished":
      // Not "can't tell": a check that ran out of time may pass when the computer is less busy. No move is advised.
      return refused(
        stopped
          ? `Batonly may not start sharing: it couldn't finish checking your Hermes program in time. This can happen when the computer is very busy. ${wayOn(turnOn)}`
          : "Batonly couldn't finish checking your Hermes program in time, so it may not start sharing with it again. This can happen when the computer is very busy.",
        false,
      );
    case "not_supported":
      return refused(`${which} is now a version Batonly doesn't work with. Choose it again or choose another.`);
    case "unknown":
      // A start refuses a version it can't tell, too: never silent here.
      return refused(
        "Batonly couldn't tell which version your Hermes program is, so it won't start sharing with it. This can happen when the computer is very busy. Choose it again or choose another.",
      );
    default:
      break;
  }
  const x = saved.refused_from;
  switch (saved.warning) {
    case "group":
      return {
        text: `Another account on this computer may be able to change your Hermes program. From version ${x} on, Batonly won't share it while that is so. Install Hermes in a folder inside your own user folder, then choose it here.`,
        choose: true,
        refused: false,
      };
    case "cannot_tell":
      return {
        text: `Batonly can't tell who else can change your Hermes program. From version ${x} on, Batonly won't share it while that is so. Install Hermes in a folder inside your own user folder, then choose it here.`,
        choose: true,
        refused: false,
      };
    case "unfinished":
      return {
        text: `Batonly couldn't finish checking your Hermes program in time. This can happen when the computer is very busy. From version ${x} on, Batonly may not start sharing when this happens.`,
        choose: false,
        refused: false,
      };
    default:
      return null;
  }
}
