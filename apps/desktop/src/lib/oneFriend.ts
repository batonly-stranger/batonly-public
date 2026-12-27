// Where a copy cannot be made: one friend at a time, said plainly (C17, #1418). What a press of "Copy invite link"
// shows before any link is copied, decided in one place, and the words of the Windows box. C44 part 2 builds the press
// itself and calls `atCopyInvite`, then `windowsLentBox` for its words; this file draws nothing. The words of C17's
// owner notices are here too; `ownerNotices.ts` turns `notices.list`'s `lent` and `disk_low` into them.
//
// - OpenClaw with no AI key, while a person already has access: the AI key box (C16), whose last line is this issue's
//   sentence, "Without a key, your agent serves one friend at a time." "Not now" copies no link, and the next press
//   opens the same box again (Dee, 13 Dec).
// - Hermes with no AI key: the key box before the first link (C16).
// - Windows, while a person already has access: the agent serves one friend at a time in this phase, with OpenClaw
//   and with Hermes (#1565 lifts it). No key box: its line "Each friend gets their own copy" would not be true there
//   (C4, #1405). The "already lent" box comes in its place (Dee, design record section 6.5).
// - Otherwise the link is copied at once, with no box. That includes an owner who removed the first friend to lend
//   to a different one.

import { LAST_LINES, type AiKeyRuntime } from "./aiKey";
import { personName, type PersonFacts } from "./personName";

/** This issue's sentence (Dee, handover eighth version, 13 Dec): the last line of OpenClaw's key box. */
export const ONE_FRIEND_LINE = LAST_LINES.openclaw[LAST_LINES.openclaw.length - 1];

const lowerFirst = (s: string) => s.charAt(0).toLowerCase() + s.slice(1);

// ---------- On Windows, with either program (Dee, design record section 6.5) ----------

/** The box at "Copy invite link" while a person has access. One button, not "Not now"; no link is copied, and the
 * next press opens the same box. */
export const WINDOWS_LENT_TITLE = "Your agent is already lent";
export const WINDOWS_LENT_CLOSE = "OK";

/** The box's lines, naming the person who has access: "remove Maya first", "remove the iPhone first", "remove your
 * friend first". */
export function windowsLentLines(holder: PersonFacts | null | undefined): string[] {
  const who = personName(holder).inside;
  return [`On Windows, your agent serves one friend at a time for now. To lend it to someone else, remove ${who} first.`];
}

/** The box, whole, for the person who has access. */
export function windowsLentBox(holder: PersonFacts | null | undefined): { title: string; lines: string[]; close: string } {
  return { title: WINDOWS_LENT_TITLE, lines: windowsLentLines(holder), close: WINDOWS_LENT_CLOSE };
}

/**
 * The owner's notice on Windows when a device could not join because a person has access. No action, no "Add an AI
 * key". The one who could not join by kind ("An iPhone", else "A friend"); the one who has access by the typed name,
 * else the kind ("an iPhone"), else "a friend".
 */
export function windowsLentNotice(joinerKind: string | null | undefined, lentTo: PersonFacts | null | undefined): string {
  const who = personName({ kind: joinerKind }).start;
  const to = personName(lentTo);
  return `${who} couldn't join, because your agent is lent to ${to.typed ? to.start : lowerFirst(to.start)}. On Windows it serves one friend at a time for now.`;
}

// ---------- The owner's notices with a key (Dee, 13 Dec) ----------

/** `lent` (`because: key`): the kind of device (`personName`'s start, "An iPhone") begins it. */
export function lentKeyLine(start: string): string {
  return `${start} couldn't join. Your agent serves one friend at a time. Add an AI key to let a second friend in.`;
}
/** Its one action: the key box in its "Save" form, with nothing to copy (that person already holds a link). */
export const ADD_AI_KEY = "Add an AI key";
/** `lifted: can_join`. It goes when that person joins. On Windows it shows only after the first person was removed. */
export const CAN_JOIN = "A second friend can join now. Ask them to open the link again.";
/** `lifted: link_ran_out`, with the action "Copy invite link" (C44 part 2 builds the press). */
export const LINK_RAN_OUT = "A second friend can join now. Their link has run out, so send them a new one.";
export const COPY_INVITE_LINK = "Copy invite link";

// ---------- Too little free space (Dee, design record section 6.5) ----------

/** The size to free, from the connector's figure in MB: rounded up to a whole or half GB; under 1 GB, "about 500 MB". */
export function spaceToFree(needMb: number): string {
  const halves = Math.max(1, Math.ceil(needMb / 512));
  if (halves === 1) return "about 500 MB";
  const gb = halves / 2;
  return `about ${Number.isInteger(gb) ? gb : gb.toFixed(1)} GB`;
}

/**
 * The owner's notice while a person waits because this computer is short of free space. Their copy of the agent is
 * made when they get in, so it is their joining that waits: Dee's "is waiting to get in" form. Not in yet, they have
 * no name (the connector keeps no peer and no typed name on a `disk_low` notice), so by kind ("An iPhone", else
 * "A friend"); on Windows with the drive. It does not say what the space is for.
 */
export function diskLowNotice(
  joinerKind: string | null | undefined,
  needMb: number,
  os: string | null | undefined,
  drive: string | null | undefined,
): string {
  const who = personName({ kind: joinerKind }).start;
  const size = spaceToFree(needMb);
  if (os === "windows") {
    const where = drive ? ` on drive ${drive}` : "";
    return `${who} is waiting to get in, because this computer is short of free space. Free up ${size}${where}, then check again.`;
  }
  const machine = os === "mac" ? "this Mac" : "this computer";
  return `${who} is waiting to get in, because ${machine} is short of free space. Free up ${size}, then check again.`;
}
/** Its one action. */
export const CHECK_AGAIN = "Check again";

// ---------- The press ----------

/** What the owner's computer knows at the press. */
export interface CopyInviteFacts {
  /** The agent program shared (`ai_key_status`'s runtime before `offered`, which hides OpenClaw on Windows). */
  runtime: AiKeyRuntime;
  /** This computer runs Windows. */
  windows: boolean;
  /** An AI key for friends' cards is saved. */
  keySaved: boolean;
  /** At least one person has access now (a live grant, removed people not counted). */
  someoneHasAccess: boolean;
}

/**
 * What a press of "Copy invite link" shows first. `copy`: the link is copied at once. `key_box`: the AI key box, in
 * its "copy" form for `runtime` ("Save and copy invite link"). `windows_lent`: `windowsLentBox` for the person who has
 * access; no link is copied.
 */
export type AtCopyInvite = { show: "copy" } | { show: "key_box"; runtime: AiKeyRuntime } | { show: "windows_lent" };

export function atCopyInvite(f: CopyInviteFacts): AtCopyInvite {
  // Hermes needs a key for the first friend already (fact 8), on Windows as well.
  if (f.runtime === "hermes" && !f.keySaved) return { show: "key_box", runtime: "hermes" };
  if (!f.someoneHasAccess) return { show: "copy" };
  // Windows serves one friend at a time, key or no key (#1565).
  if (f.windows) return { show: "windows_lent" };
  if (f.runtime === "openclaw" && !f.keySaved) return { show: "key_box", runtime: "openclaw" };
  return { show: "copy" };
}
