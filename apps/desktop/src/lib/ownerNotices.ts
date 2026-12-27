/**
 * C49 (#1450) part 3: the owner's notices in the main window, built from the connector's `notices.list` (codes only,
 * ui-contract.md § 5.5) into Dee's words. A person is named by C46's one naming function (`personName`): the name the
 * owner typed, else the kind of device, else "A friend". No notice shows a device code or a name a device gave.
 *
 * Words are Dee's (13 Dec and 15 Dec), exactly. The swap's middle sentences are hers too, kept once in
 * `crates/batonly-core/src/invite.rs` (`words`); the test checks the copies here against that file.
 *
 * What a notice offers: at most one action, except the joined notice ("Add name" and "Remove", the issue's own
 * acceptance). A paused notice's "Check again" (or "Check with six words" after a key move, Dee: that person may never
 * have been checked) opens the owner's six-word box at once (C49 part 4b; the Steerer's (a)). The out notice's
 * "Copy invite link" comes with the invite link in the sharing window; until then that notice shows with no action.
 */
import { revealHidden } from "./format";
import { browserPaused } from "./personCheck";
import { personName, type PersonName } from "./personName";
import { CAN_JOIN, LINK_RAN_OUT, diskLowNotice, lentKeyLine, windowsLentNotice } from "./oneFriend";

/** One row of `notices.list`, as the connector gives it. */
export interface NoticeRow {
  notice: string;
  what: string;
  at?: string;
  peer?: string;
  kind?: string | null;
  name?: string | null;
  copied_at?: string | null;
  out_passed?: number | null;
  stopped?: boolean;
  said?: string | null;
  /** `lent` (C17): `key` or `windows`. */
  because?: string | null;
  /** `lent` (C17), once the agent is free for that person: `can_join` or `link_ran_out`. */
  lifted?: string | null;
  /** `lent` (C17): the person the agent is lent to, while paired, by the typed name and the kind. */
  lent_to?: string | null;
  lent_to_name?: string | null;
  lent_to_kind?: string | null;
  /** `disk_low` (C17): how much more free space, in MB; where this runs; on Windows, the drive. */
  need_mb?: number | null;
  os?: string | null;
  drive?: string | null;
}

/**
 * `add_ai_key` (C17): the key box in its "Save" form; `check_again` (C17): try a person waiting for space now. Neither
 * names a device. `six_words_again` / `six_words` (C49 part 4b): a paused person's "Check again" / "Check with six
 * words", which open the owner's six-word box.
 */
export type NoticeAction = "add_name" | "remove" | "add_ai_key" | "check_again" | "six_words_again" | "six_words";

export interface NoticeView {
  id: string;
  /** The first line, when the notice has a title of its own (the swap). */
  title: string | null;
  /** The sentences, in order. */
  lines: string[];
  actions: NoticeAction[];
  /** The device "Remove" and "Add name" act on. */
  peer: string | null;
}

/** The button words. */
export const ADD_NAME = "Add name";
export const REMOVE = "Remove";
export const CLOSE = "Close";
/** A paused notice's action (Dee, 13 and 15 Dec): both open the six-word box. */
export const CHECK_AGAIN = "Check again";
export const CHECK_WITH_SIX_WORDS = "Check with six words";

/** The swap's sentences (N3, C14), as `batonly_core::invite::words` keeps them. */
export const SWAP_OUT = "It was opened on another device first, and that device is out now.";
export function swapStopped(outPassed: number | null | undefined): string | null {
  if (typeof outPassed !== "number" || outPassed <= 0) return null;
  return outPassed === 1 ? "1 card it had passed was stopped." : `${outPassed} cards it had passed were stopped.`;
}

/** The left notice for a person with no typed name and no kind (Dee, 15 Dec). */
export const LEFT_NO_NAME = "A friend left. They need a new link from you to come back.";

/** "Add name": the field as the owner's own name box has it (Dee, 15 Dec). */
export const NAME_LABEL = "Name";
export const SAVE = "Save";
export const CANCEL = "Cancel";
export const NAME_MAX = 30;
export const NAME_EMPTY = "Type a name first.";
export const NAME_HIDDEN = "This name has hidden characters. Type it again by hand.";

/** Why a typed name can't be saved, in Dee's words, or `null` when it can. */
export function nameProblem(typed: string): string | null {
  const name = typed.trim();
  if (name === "") return NAME_EMPTY;
  if (revealHidden(name).hidden > 0) return NAME_HIDDEN;
  return null;
}

/** "The card your agent was working on was stopped.": a leaving or a key move that stopped a card. */
export const CARD_STOPPED = "The card your agent was working on was stopped.";

/** "14:05", the time of day the link was handed out, in this computer's time. */
export function clockTime(at: string | null | undefined): string | null {
  if (typeof at !== "string") return null;
  const t = Date.parse(at);
  if (Number.isNaN(t)) return null;
  return new Date(t).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
}

/** Which form of a person's name: typed, a kind, or neither. */
function who(p: PersonName, n: NoticeRow): "typed" | "kind" | "none" {
  if (p.typed) return "typed";
  return personName({ kind: n.kind }).start === personName(null).start ? "none" : "kind";
}

function joined(n: NoticeRow, p: PersonName): string[] {
  const time = clockTime(n.copied_at);
  return [time ? `${p.start} joined. With the link you copied at ${time}.` : `${p.start} joined.`];
}

/** The swap names only the kind of the device now in, never a typed name (Dee, 15 Dec). */
function swapped(n: NoticeRow): { title: string; lines: string[] } {
  const kind = personName({ kind: n.kind });
  const known = who(kind, n) === "kind";
  const title = known ? `The link moved to ${lower(kind.start)}.` : "The link moved to another device.";
  const lines = [SWAP_OUT];
  const stopped = swapStopped(n.out_passed);
  if (stopped) lines.push(stopped);
  lines.push(
    known
      ? `If ${kind.inside} isn't who you sent the link to, remove it. Removing it ends the link too.`
      : "If you don't know who has it now, remove it. Removing it ends the link too.",
  );
  return { title, lines };
}

function linkUsed(n: NoticeRow, p: PersonName): string[] {
  const first = "Someone tried a link that's already been used.";
  if (!n.peer) return [first];
  switch (who(p, n)) {
    case "typed":
      return [first, `It let in ${p.start}. If that isn't who you sent it to, remove ${p.start}.`];
    case "kind":
      return [first, `It let in ${lower(p.start)}. If that isn't who you sent it to, remove it.`];
    default:
      return [first, "It let in a friend. If that isn't who you sent it to, remove them."];
  }
}

/** "A Windows computer" → "a Windows computer": the kind inside a sentence keeps its own capitals. */
function lower(start: string): string {
  return start.charAt(0).toLowerCase() + start.slice(1);
}

function left(n: NoticeRow, p: PersonName): string[] {
  const lines =
    who(p, n) === "typed"
      ? [`${p.start} left. ${p.start} needs a new link from you to come back.`]
      : who(p, n) === "kind"
        ? [`${p.start} left. It needs a new link from you to come back.`]
        : [LEFT_NO_NAME];
  if (n.stopped) lines.push(CARD_STOPPED);
  return lines;
}

function keyChanged(n: NoticeRow, p: PersonName): string[] {
  const lines =
    who(p, n) === "typed"
      ? [`${p.start} is out. ${p.start}'s device changed in a way Batonly couldn't check. ${p.start} needs a new link from you to come back.`]
      : who(p, n) === "kind"
        ? [`${p.start} is out. It changed in a way Batonly couldn't check, and needs a new link from you to come back.`]
        : ["A friend is out. Their device changed in a way Batonly couldn't check. They need a new link from you to come back."];
  if (n.stopped) lines.push(CARD_STOPPED);
  return lines;
}

function paused(n: NoticeRow, p: PersonName): string[] | null {
  const w = who(p, n);
  const head = `${p.start} is paused.`;
  switch (n.said) {
    case "friend":
      return [
        w === "typed"
          ? `${head} ${p.start} said the six words were different.`
          : w === "kind"
            ? `${head} The person using it said the six words were different.`
            : `${head} Your friend said the six words were different.`,
      ];
    case "failed":
      return [`${head} The six-word check failed.`];
    case "cut_off":
      return [`${head} The six-word check was cut off.`];
    case "changed":
      return [
        w === "typed"
          ? `${head} ${p.start}'s device changed, so Batonly needs a six-word check before it takes ${p.start}'s cards.`
          : w === "kind"
            ? `${head} It changed, so Batonly needs a six-word check before it takes its cards.`
            : `${head} Their device changed, so Batonly needs a six-word check before it takes their cards.`,
      ];
    default:
      // A cause this app does not know: not shown, rather than said wrong.
      return null;
  }
}

/**
 * C17: a device that could not join on a link (`lent`, `disk_low`), named by its kind only. With `lifted`, the words
 * after a key was saved. "Copy invite link" on a link that ran out comes with the invite link (C44 part 2); until then
 * that notice shows with no action, as the out notice does.
 */
function oneFriend(n: NoticeRow, p: PersonName): { lines: string[]; actions: NoticeAction[] } | null {
  if (n.what === "disk_low") {
    if (typeof n.need_mb !== "number" || !(n.need_mb > 0)) return null;
    return { lines: [diskLowNotice(n.kind, n.need_mb, n.os, n.drive)], actions: [CHECK_AGAIN_ACTION] };
  }
  if (n.lifted === "can_join") return { lines: [CAN_JOIN], actions: [] };
  if (n.lifted === "link_ran_out") return { lines: [LINK_RAN_OUT], actions: [] };
  if (n.lifted !== undefined && n.lifted !== null) return null;
  switch (n.because) {
    case "key":
      // The kind is from the connector's closed list; one this app does not know is not said wrong.
      return who(p, n) === "kind" ? { lines: [lentKeyLine(p.start)], actions: [ADD_AI_KEY_ACTION] } : null;
    case "windows":
      return { lines: [windowsLentNotice(n.kind, { typedName: n.lent_to_name, kind: n.lent_to_kind })], actions: [] };
    default:
      return null;
  }
}

/**
 * The notice in Dee's words, or `null` for one this app does not know how to say. `browser`: the person joined in a
 * browser and is offered no six-word check there (`noCheckInBrowser`: `joined_by_link` without C40's `browser_check`): a paused notice then has Dee's
 * browser line and "Remove" only (C49 part 4c).
 */
export function noticeView(n: NoticeRow, browser = false): NoticeView | null {
  if (typeof n?.notice !== "string" || n.notice === "") return null;
  const p = personName({ typedName: n.name, kind: n.kind });
  const peer = typeof n.peer === "string" && n.peer !== "" ? n.peer : null;
  const view = (lines: string[], actions: NoticeAction[], title: string | null = null): NoticeView => ({
    id: n.notice,
    title,
    lines: lines.filter((l) => l !== ""),
    actions: peer ? actions : [],
    peer,
  });
  switch (n.what) {
    case "joined":
      return view(joined(n, p), [ADD_NAME_ACTION, REMOVE_ACTION]);
    case "replaced": {
      const s = swapped(n);
      return view(s.lines, [REMOVE_ACTION], s.title);
    }
    case "link_used":
      return view(linkUsed(n, p), [REMOVE_ACTION]);
    case "left":
      return view(left(n, p), []);
    case "key_changed":
      return view(keyChanged(n, p), []);
    case "paused": {
      if (browser) return view([browserPaused(p)], [REMOVE_ACTION]);
      const lines = paused(n, p);
      return lines ? view(lines, [n.said === "changed" ? "six_words" : "six_words_again"]) : null;
    }
    case "lent":
    case "disk_low": {
      // No device is named (N3): only the kind, so no typed name either.
      const o = oneFriend(n, personName({ kind: n.kind }));
      return o ? { id: n.notice, title: null, lines: o.lines.filter((l) => l !== ""), actions: o.actions, peer: null } : null;
    }
    default:
      return null;
  }
}

const ADD_NAME_ACTION: NoticeAction = "add_name";
const REMOVE_ACTION: NoticeAction = "remove";
const ADD_AI_KEY_ACTION: NoticeAction = "add_ai_key";
const CHECK_AGAIN_ACTION: NoticeAction = "check_again";

/**
 * `notices.list`'s rows, read defensively: anything that is not a row is left out. `browser`: the devices that joined
 * in a browser and are offered no check there (`noCheckInBrowser`).
 */
export function readNotices(v: unknown, browser: ReadonlySet<string> = new Set()): NoticeView[] {
  const list = typeof v === "object" && v !== null ? (v as Record<string, unknown>).notices : null;
  if (!Array.isArray(list)) return [];
  return list
    .filter((r): r is NoticeRow => typeof r === "object" && r !== null)
    .map((n) => noticeView(n, typeof n.peer === "string" && browser.has(n.peer)))
    .filter((x): x is NoticeView => x !== null && x.lines.length > 0);
}
