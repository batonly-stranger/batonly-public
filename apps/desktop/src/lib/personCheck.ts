/**
 * C49 (#1450) part 4b: the person's page and the owner's six-word box, in Dee's words (13 and 15 Dec, and the issue's
 * own acceptance lines), exactly. A person is named by C46's one naming function (`personName`); the box's "this
 * iPhone" form is derived from its inside form ("the iPhone"), as the Rust dialog's `person_name::check_inside` does.
 *
 * What is read: `peers.list`'s row (`typed_name`, `kind`, `paired_at`, `safety_code_verified`, `checked_at`, `paused`,
 * `joined_by_link`) and `reverify.view`'s `check` (codes only). Nothing here is shown from a device's own name.
 *
 * A form Dee has not given yet is an empty `OPEN_` constant (listed in `OPEN_WORDS`); its test fails while any is
 * empty (the Steerer's rule), so this part can't reach a release with a hole in it.
 */
import type { ConnectorReverifyCheck } from "./api";
import { personName, type PersonName } from "./personName";

/** Which form of a person's name a sentence takes. */
export type Who = "typed" | "kind" | "none";

export function whoOf(p: PersonName): Who {
  if (p.typed) return "typed";
  return p.start === personName(null).start ? "none" : "kind";
}

/** "Maya", "this iPhone" or "your friend": the box's form (Dee, 15 Dec). */
export function thisForm(p: PersonName): string {
  switch (whoOf(p)) {
    case "typed":
      return p.start;
    case "kind":
      return `this ${p.inside.replace(/^the /, "")}`;
    default:
      return p.inside;
  }
}

const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** "iPhone", "Windows computer": the kind as a bare word, for the page's grey line. */
export function bareKind(kind: string | null | undefined): string | null {
  const p = personName({ kind });
  return whoOf(p) === "kind" ? p.inside.replace(/^the /, "") : null;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;

/** "13 Dec" (the row's date form), or null when the time can't be read. */
export function dayMonth(at: unknown): string | null {
  if (typeof at !== "string") return null;
  const t = Date.parse(at);
  if (Number.isNaN(t)) return null;
  // Dee's form, "13 Dec": three-letter months whatever the locale data says ("Sept").
  const d = new Date(t);
  return `${d.getDate()} ${MONTHS[d.getMonth()]}`;
}

/**
 * Forms Dee has not given yet, by name: each an empty `OPEN_` constant until she does. Empty now (her seven of 15 Dec
 * are in); the test still fails if one is added and left empty.
 */
export const OPEN_WORDS: Readonly<Record<string, string>> = {};

// ---- The box (Dee, 15 Dec). ----

export const YES_SAME = "Yes, the same";
export const NO_DIFFERENT = "No, different";
export const CANCEL = "Cancel";
export const CHECK_AGAIN = "Check again";
export const CLOSE = "Close";
/**
 * `bad_commitment`: the other side's answer did not fit what it promised. In the owner's box (always the initiator) it
 * comes only from the friend's side and pauses nobody on this computer.
 */
export const FAILED = "The check failed. Nothing was confirmed.";
/** Ends that pause nobody and change nothing (busy, rate_limited, stale_key, out_of_order, error; a refused start). */
export const NOT_NOW = "The check couldn't be done just now. Nothing was changed.";
export const CUT_OFF = "The check was cut off before it finished. Nothing was confirmed.";
export const NEITHER_ANSWERED = "Neither of you answered in time. Nothing was confirmed.";
/**
 * A paused friend who joined in a browser (`joined_by_link`), where a six-word check isn't possible yet (Sam, 15 Dec:
 * the check is app-only). Dee's words (15 Dec), with "Remove" as its only action. No path pauses a browser friend
 * today (C49 part 4c: a browser never moves its device key), so it shows only if one ever is.
 */
export function browserPaused(p: PersonName): string {
  const rest = "is paused. A six-word check isn't possible in a browser yet, so";
  switch (whoOf(p)) {
    case "typed":
      return `${p.start} ${rest} ${p.start} needs a new link from you. Remove ${p.start}, then copy a new link.`;
    case "kind":
      return `${p.start} ${rest} the person using it needs a new link from you. Remove ${thisForm(p)}, then copy a new link.`;
    default:
      return `A friend ${rest} your friend needs a new link from you. Remove them, then copy a new link.`;
  }
}

export function boxTitle(p: PersonName): string {
  return `Check ${thisForm(p)} with six words`;
}

/** "Maya is paused and can pass no cards until a check passes. If it does not pass, press Remove." */
export function pausedLine(p: PersonName): string {
  const rest = "is paused and can pass no cards until a check passes. If it does not pass, press Remove.";
  switch (whoOf(p)) {
    case "typed":
      return `${p.start} ${rest}`;
    case "kind":
      return `${capital(thisForm(p))} ${rest}`;
    default:
      return `Your friend ${rest}`;
  }
}

/**
 * Where the friend opens the check and the button they press: the app and "Accept", or, for a friend who came in by a
 * link (C40, Dee, 16 Dec; only while the check is offered in a browser, never in the beta), "your agent's page" and
 * "Check now".
 */
function waiting(p: PersonName, byLink: boolean): string[] {
  const open = byLink ? "open your agent's page and press “Check now”" : "open Batonly and press “Accept”";
  switch (whoOf(p)) {
    case "typed":
      return [`Waiting for ${p.start}. Ask ${p.start} to ${open}. The six words show on both screens then.`];
    case "kind":
      return [`Waiting for ${thisForm(p)}. Ask the person using ${thisForm(p)} to ${open}. The six words show on both screens then.`];
    default:
      return [`Waiting for your friend. Ask your friend to ${open}. The six words show on both screens then.`];
  }
}

function compareHead(p: PersonName, again: boolean): string {
  return `Checking ${thisForm(p)}${again ? " again" : ""}. Read these six words to each other. Are they the same?`;
}

function matched(p: PersonName, wasPaused: boolean): string[] {
  switch (whoOf(p)) {
    case "typed":
      return [`${p.start} is checked. You said the six words were the same.`, ...(wasPaused ? [`${p.start} can pass cards again.`] : [])];
    case "kind":
      return [`${capital(thisForm(p))} is checked. You said the six words were the same.`, ...(wasPaused ? ["It can pass cards again."] : [])];
    default:
      return ["Your friend is checked. You said the six words were the same.", ...(wasPaused ? ["Your friend can pass cards again."] : [])];
  }
}

function ownerDifferent(p: PersonName): string[] {
  const w = whoOf(p);
  const who = w === "typed" ? p.start : w === "kind" ? capital(thisForm(p)) : "Your friend";
  const head = `${who} is paused. You said the six words were different.`;
  return [head, pausedLine(p)];
}

function friendDifferent(p: PersonName): string[] {
  const w = whoOf(p);
  const head =
    w === "typed"
      ? `${p.start} is paused. ${p.start} said the six words were different.`
      : w === "kind"
        ? // Inside the box (one person) the kind starts a sentence as "This iPhone"; the notices keep "An iPhone".
          `${capital(thisForm(p))} is paused. The person using it said the six words were different.`
        : "A friend is paused. Your friend said the six words were different.";
  return [head, pausedLine(p)];
}

function notInTime(p: PersonName): string {
  switch (whoOf(p)) {
    case "typed":
      return `${p.start} didn't accept in time. Nothing was changed.`;
    case "kind":
      return `The person using ${thisForm(p)} didn't accept in time. Nothing was changed.`;
    default:
      return "Your friend didn't accept in time. Nothing was changed.";
  }
}

function declined(p: PersonName): string {
  const w = whoOf(p);
  return w === "typed"
    ? `${p.start} didn't accept the check. Nothing was changed.`
    : w === "kind"
      ? `The person using ${thisForm(p)} didn't accept the check. Nothing was changed.`
      : "Your friend didn't accept the check. Nothing was changed.";
}

export type BoxButton = "cancel" | "yes" | "no" | "again" | "close";

export interface BoxView {
  lines: string[];
  /** The six words, only while they are compared. */
  words: string[] | null;
  buttons: BoxButton[];
  /** The owner's own "Cancel" ended it: the box closes with nothing to say. */
  closes: boolean;
}

/**
 * What the box says for the check as `reverify.view` gives it. `again`: the box was opened to check a person again (a
 * paused or checked person); `wasPaused`: the person was paused when the box opened; `byLink`: the person came in by a
 * link (`joined_by_link`), so they answer on your agent's page (C40).
 */
export function boxView(
  check: ConnectorReverifyCheck | null,
  p: PersonName,
  again: boolean,
  wasPaused: boolean,
  byLink = false,
): BoxView {
  const v = (lines: string[], buttons: BoxButton[], words: string[] | null = null, closes = false): BoxView => ({
    lines: lines.filter((l) => l !== ""),
    words,
    buttons,
    closes,
  });
  // Nothing yet (the start is on its way), or the friend's own check of this computer: not this box's.
  if (check === null || check.side !== "initiator") return v(waiting(p, byLink), ["close"]);
  switch (check.stage) {
    case "waiting_for_peer":
    case "waiting_for_reveal":
    case "prompt":
      return v(waiting(p, byLink), ["cancel"]);
    case "compare":
      return v([compareHead(p, again)], ["yes", "no"], Array.isArray(check.words) ? check.words : []);
    default:
      break;
  }
  const retry: BoxButton[] = ["again", "close"];
  switch (check.outcome) {
    case "match":
      // Only the owner's own yes on words this check showed is a match the box tells.
      return !check.by_peer && check.words_shown ? v(matched(p, wasPaused), ["close"]) : v([FAILED], retry);
    case "mismatch":
      return v(check.by_peer ? friendDifferent(p) : ownerDifferent(p), retry);
    case "timeout":
      return v([check.words_shown ? NEITHER_ANSWERED : notInTime(p)], retry);
    case "declined":
      return v([declined(p)], retry);
    case "cancelled":
      if (!check.by_peer) return v([], ["close"], null, true);
      // The friend took it back: before the words, as a decline; after them, cut off.
      return v([check.words_shown ? CUT_OFF : declined(p)], retry);
    case "incomplete":
      // In the owner's box (always the initiator) a cut-off or failed check comes only from the friend's side and
      // pauses nobody on this computer (Dee, 15 Dec): the row stays as it was.
      return v([CUT_OFF], retry);
    case "bad_commitment":
      return v([FAILED], retry);
    case "busy":
    case "rate_limited":
    case "stale_key":
    case "out_of_order":
    case "error":
      return v([NOT_NOW], retry);
    default:
      // An end this app does not know: it may have paused, so nothing is said to be unchanged.
      return v([FAILED], retry);
  }
}

// ---- The person's page (Dee, 13 and 15 Dec). ----

export const LIMITS = "Limits";
export const LIMIT_LINES = [
  "Each card can run for up to 60 minutes.",
  "Each card can cost you up to US$0.50.",
  "Two cards at a time.",
  // True in this build: access ends 90 days after admission (PR 1674, "after 90 days without a card", is not in).
  "Access ends 90 days after joining.",
] as const;
export const ADD_NAME = "Add name";
export const REMOVE = "Remove";
export const NOT_CHECKED_HELP = "You read six words to each other, to make sure it's really the person you invited.";

/** One row of `peers.list`, as the page reads it. */
export interface PersonRow {
  peer: string;
  typed_name?: string | null;
  kind?: string | null;
  paired_at?: string | null;
  safety_code_verified?: boolean;
  checked_at?: string | null;
  paused?: { said?: string; at?: string } | null;
  joined_by_link?: boolean;
  /**
   * C40: set by the connector only with `joined_by_link`, and only while it offers the six-word check in a browser
   * (`six_words::BROWSER_SIX_WORD_CHECK`, off for the beta). The app keeps no switch of its own.
   */
  browser_check?: boolean;
  own_device?: boolean;
}

/**
 * A friend who joined in a browser while the connector does not offer them a six-word check (the beta: Sam, 15 Dec).
 * Such a person gets no check row, and only if paused the browser line.
 */
export function noCheckInBrowser(row: Pick<PersonRow, "joined_by_link" | "browser_check">): boolean {
  return row.joined_by_link === true && row.browser_check !== true;
}

export type RowAction = "check" | "check_again" | null;

export interface CheckRow {
  text: string;
  action: RowAction;
  /** The line under the row (the help under "Not checked", the paused line), or "". */
  under: string;
}

export const CHECK_WITH_SIX_WORDS = "Check with six words";

/** "iPhone · Joined on 13 Dec": the bare kind only when the title is a typed name. */
export function greyLine(row: PersonRow): string {
  const p = personName({ typedName: row.typed_name, kind: row.kind });
  const day = dayMonth(row.paired_at);
  const joined = day ? `Joined on ${day}` : "";
  const kind = p.typed ? bareKind(row.kind) : null;
  return [kind, joined].filter((x): x is string => !!x).join(" · ");
}

/**
 * The six-word row. A friend who joined in a browser has none while no check is offered there (Sam, 15 Dec: the beta),
 * and only if paused the browser line instead, with no action on it ("Remove" is the page's own button). With the
 * check offered (`browser_check`, C40), such a friend has the same row as anyone.
 */
export function checkRow(row: PersonRow): CheckRow | null {
  const p = personName({ typedName: row.typed_name, kind: row.kind });
  if (noCheckInBrowser(row)) return row.paused ? { text: browserPaused(p), action: null, under: "" } : null;
  const paused = row.paused;
  if (paused && typeof paused.said === "string") {
    const d = dayMonth(paused.at) ?? "";
    const under = pausedLine(p);
    switch (paused.said) {
      case "owner":
        return { text: `You said the six words were different on ${d}`, action: "check_again", under };
      case "friend":
        return {
          text: p.typed ? `${p.start} said the six words were different on ${d}` : `The other side said the six words were different on ${d}`,
          action: "check_again",
          under,
        };
      case "failed":
        return { text: `The six-word check failed on ${d}`, action: "check_again", under };
      case "cut_off":
        return { text: `The six-word check was cut off on ${d}`, action: "check_again", under };
      case "changed": {
        const w = whoOf(p);
        const text = w === "typed" ? `${p.start}'s device changed on ${d}` : w === "kind" ? `${capital(thisForm(p))} changed on ${d}` : `Your friend's device changed on ${d}`;
        return { text, action: "check", under };
      }
      default:
        // A cause this app does not know: still paused, still checkable.
        return { text: "", action: "check_again", under };
    }
  }
  if (row.safety_code_verified) {
    // Words compared at pairing have no check date of their own: the pairing's.
    const d = dayMonth(row.checked_at ?? row.paired_at);
    return { text: d ? `Checked with six words on ${d}` : "Checked with six words", action: null, under: "" };
  }
  return { text: "Not checked", action: "check", under: NOT_CHECKED_HELP };
}

export function actionLabel(a: RowAction): string {
  return a === "check" ? CHECK_WITH_SIX_WORDS : a === "check_again" ? CHECK_AGAIN : "";
}
