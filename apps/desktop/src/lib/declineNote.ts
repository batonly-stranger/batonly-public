// B's note to A on a decline (#407): the field in B's approval dialog, and
// the lines A's task view shows for a task the other person declined.
// The connector checks the note (policy.rs `DeclineNote::parse`): trimmed
// as Rust's `str::trim` trims, at most 500 characters (Unicode scalar
// values, not bytes or UTF-16 units), plain text with line breaks.
import { isolate } from "./resend";
import { quotedDevice } from "./format";
import type { TaskView } from "./types";

/** Most characters of a note, after trimming (`DECLINE_NOTE_MAX_CHARS`). */
export const NOTE_MAX = 500;
/** Past this many characters the field shows how many it holds. */
export const NOTE_COUNT_FROM = 400;

// Rust's `char::is_whitespace` (Unicode White_Space), which `str::trim`
// uses; JavaScript's `trim` differs (U+FEFF, U+0085).
const WS = "\\t\\n\\v\\f\\r \\u0085\\u00A0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000";
const LEAD = new RegExp(`^[${WS}]+`);
const TRAIL = new RegExp(`[${WS}]+$`);

/** `s` trimmed as the connector trims a note. */
export function trimNote(s: string): string {
  return s.replace(LEAD, "").replace(TRAIL, "");
}

/** Characters as the connector counts them (Unicode scalar values). */
export function noteChars(s: string): number {
  return Array.from(s).length;
}

/** How many characters of the note count against the limit (after trimming). */
export function noteLength(raw: string): number {
  return noteChars(trimNote(raw));
}

/**
 * What the field keeps of `next`, typed over `before`: `next` while its
 * trimmed text is within `NOTE_MAX`. Past it, text put into a field that
 * was already full (nothing of `before` replaced) is not taken: `before`
 * stands. Any other edit (a paste, or a paste over a selection, even over
 * the whole full field) keeps the first `NOTE_MAX` characters of `next`,
 * after any white space it starts with.
 */
export function limitNote(before: string, next: string): string {
  if (noteLength(next) <= NOTE_MAX) return next;
  if (noteLength(before) >= NOTE_MAX && insertsInto(before, next)) return before;
  const lead = next.length - next.replace(LEAD, "").length;
  const chars = Array.from(next.slice(lead));
  return next.slice(0, lead) + chars.slice(0, NOTE_MAX).join("");
}

/**
 * Whether `next` is `before` with text put in at one place and nothing of it removed or replaced.
 * Known limit: the field sees only the old and new values, so a select-all paste that starts and
 * ends like the old text cannot be told from an insertion and is refused, not cut.
 */
function insertsInto(before: string, next: string): boolean {
  if (next.length < before.length) return false;
  let start = 0;
  while (start < before.length && before[start] === next[start]) start++;
  let end = 0;
  while (end < before.length - start && before[before.length - 1 - end] === next[next.length - 1 - end]) end++;
  return start + end === before.length;
}

/** The note to send with a decline: trimmed, or undefined when empty. */
export function noteToSend(raw: string | undefined): string | undefined {
  const t = trimNote(raw ?? "");
  return t === "" ? undefined : t;
}

/** The label of the field is "Note for <name>" and this, with the asker's name as the dialog shows it. */
export const NOTE_LABEL_END = ` (optional, they will see it, up to ${NOTE_MAX} characters)`;

/** The counter, shown only past `NOTE_COUNT_FROM` characters. */
export function noteCounter(raw: string): string | null {
  const n = noteLength(raw);
  return n > NOTE_COUNT_FROM ? `${n} of ${NOTE_MAX} characters` : null;
}

// The connector's own words on an `approval_denied` without a note. Neither
// is a note B wrote. They must stay equal to the connector's strings, which
// the connector's test `orchestrator::drive::desktop_lines_tests::
// declined_and_failed_details_match_the_desktop` pins: change both together.
/** At the task's start: crates/batonly-connector/src/policy.rs `APPROVAL_DENIED_DETAIL` (`resolve_approval`). */
export const CONNECTOR_DECLINED_DETAIL = "B declined the task";
/** Mid-task, the FAILED's default detail: crates/batonly-connector/src/orchestrator/drive.rs `failure_detail`. */
export const CONNECTOR_AGENT_FAILED_DETAIL = "B's agent failed the task";
const NO_NOTE = new Set([CONNECTOR_DECLINED_DETAIL, CONNECTOR_AGENT_FAILED_DETAIL]);

/** Whether the task ended because the other person declined it. */
export function isDeclined(t: Pick<TaskView, "reason">): boolean {
  return t.reason === "approval_denied";
}

/**
 * The note the other person wrote with their decline, as A shows it: the
 * status message of an `approval_denied` task unless it is one of the
 * connector's fixed lines. Their text, so never trusted for length: cut
 * to `NOTE_MAX` characters (the last one an ellipsis when cut). Null with
 * no note.
 */
export function declineNote(t: Pick<TaskView, "reason" | "status_message">): string | null {
  if (!isDeclined(t) || t.status_message === null) return null;
  const said = trimNote(t.status_message);
  if (said === "" || NO_NOTE.has(said)) return null;
  const chars = Array.from(said);
  return chars.length <= NOTE_MAX ? said : `${chars.slice(0, NOTE_MAX - 1).join("")}…`;
}

/** "<name> declined this task.", with the other device's name as the app shows it. */
export function declinedWords(peerName: string | null | undefined): string {
  return `${isolate(quotedDevice(peerName))} declined this task.`;
}

/** The start of the note's line: "<name> wrote: ". */
export function wroteWords(peerName: string | null | undefined): string {
  return `${isolate(quotedDevice(peerName))} wrote: `;
}
