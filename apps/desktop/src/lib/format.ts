// Pure display helpers. Tested in format.test.ts.

import lookalike from "./lookalike.json";
import type { Caps, CollapsedRun, DisplayStatus, TaskView, Usage } from "./types";

/** Colour family for a status badge. */
export type Tone = "neutral" | "progress" | "attention" | "success" | "danger" | "muted";

export function tone(status: DisplayStatus): Tone {
  switch (status) {
    case "sending":
    case "waiting_for_b":
    case "delivered":
    case "queued_at_b":
      return "neutral";
    case "working":
      return "progress";
    case "needs_answer":
    case "waiting_for_approval":
      return "attention";
    case "done":
      return "success";
    case "failed":
    case "interrupted":
    case "stopped_at_limit":
    case "declined_by_b":
    case "not_accepted":
    case "not_delivered":
      return "danger";
    case "canceled":
      return "muted";
  }
}

/** Statuses where nothing more will happen to the task. */
export function isFinished(status: DisplayStatus): boolean {
  return [
    "done",
    "failed",
    "interrupted",
    "stopped_at_limit",
    "canceled",
    "declined_by_b",
    "not_accepted",
    "not_delivered",
  ].includes(status);
}

/** "just now", "5 min ago", "3 h ago", or a date. */
export function relativeTime(iso: string, now: number = Date.now()): string {
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "";
  const s = Math.max(0, Math.round((now - then) / 1000));
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86_400) return `${Math.round(s / 3600)} h ago`;
  return new Date(then).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

/** 90 -> "1 min 30 s", 7200 -> "2 h". */
export function duration(seconds: number): string {
  if (seconds < 60) return `${seconds} s`;
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  const parts: string[] = [];
  if (h) parts.push(`${h} h`);
  if (m) parts.push(`${m} min`);
  if (s && !h) parts.push(`${s} s`);
  return parts.join(" ");
}

/** The decimal USD format the protocol accepts (batonly-core's `Usd`), for `<input pattern>`. */
export const USD_PATTERN = "(0|[1-9][0-9]{0,8})(\\.[0-9]{1,12})?";
const USD_RE = new RegExp(`^${USD_PATTERN}$`);

/** Whether `s` is a USD amount the protocol accepts, like "0.50" (not ".5", "007" or "1."). */
export function isUsd(s: unknown): s is string {
  return typeof s === "string" && USD_RE.test(s.trim());
}

/** "$0.50", keeping the decimal string exact (money is never a float). Malformed input shows "—". */
export function usd(amount: unknown): string {
  if (!isUsd(amount)) return "—";
  const [whole, frac = ""] = amount.trim().split(".");
  const cents = (frac + "00").slice(0, Math.max(2, frac.replace(/0+$/, "").length));
  return `$${whole}.${cents}`;
}

/** A task's limits in one line. The spend is named as the cap it is (where the task is asked to stop), not as a maximum. */
export function capsSummary(caps: Caps): string {
  const parts: string[] = [];
  if (caps.spend_usd) parts.push(`${usd(caps.spend_usd)} spend cap`);
  if (caps.wall_clock_s) parts.push(duration(caps.wall_clock_s));
  if (caps.turns) parts.push(`${caps.turns} turns`);
  return parts.length ? parts.join(" · ") : "no caps";
}

/**
 * The usage line of a task, saying who paid (ui-contract § 2.8, `payer`).
 * `peer` is the other device already quoted and isolated (`isolate(quotedDevice(...))`), never a raw name;
 * "the other device" when the screen has none.
 * - `requester` (A's own key, Modes 2 and 3): the amount, bare.
 * - `provider` (B's key, Mode 1): the other device's spend, never shown as A's: "paid by {peer}", with the amount
 *   when it is known.
 * - absent or unrecognised: "(who paid is unknown)" after the amount; the amount is not claimed as A's.
 * - `cost_source: "unknown"` is "cost unknown" whoever paid, never `$0.00` (§ 2.8: it is a Mode 1 value). A missing
 *   or malformed figure is "cost unknown" too, except on a provider record, where the other device reported none
 *   and the line says only who paid.
 */
export function usageSummary(usage: Usage | null, peer: string | null = null): string {
  if (!usage) return "No usage reported yet";
  const payer = usage.payer === "requester" || usage.payer === "provider" ? usage.payer : "unknown";
  const priced = usage.cost_source !== "unknown";
  const amount = priced && usage.cost_usd && isUsd(usage.cost_usd) ? usd(usage.cost_usd) : null;
  const who = peer ?? "the other device";
  let cost: string;
  if (payer === "requester") cost = amount ?? "cost unknown";
  else if (payer === "provider") {
    const known = amount ?? (usage.cost_source === "unknown" || usage.cost_usd ? "cost unknown" : null);
    cost = known ? `${known}, paid by ${who}` : `paid by ${who}`;
  } else cost = `${amount ?? "cost unknown"} (who paid is unknown)`;
  const tail = usage.is_final ? "" : " so far";
  return `${cost} · ${usage.turns} turns · ${duration(usage.wall_clock_s)}${tail}`;
}

/** Exact absolute difference of two valid USD strings as a USD string (BigInt over 12 decimals; never floats). */
function usdDifference(a: string, b: string): string {
  const scaled = (x: string) => {
    const [whole = "0", frac = ""] = x.trim().split(".");
    return BigInt(whole) * 10n ** 12n + BigInt(frac.padEnd(12, "0"));
  };
  const d = scaled(a) - scaled(b);
  const n = d < 0n ? -d : d;
  const frac = (n % 10n ** 12n).toString().padStart(12, "0").replace(/0+$/, "");
  return `${n / 10n ** 12n}${frac ? `.${frac}` : ""}`;
}

/**
 * The provider's own figure beside B's cost (U-28 part 2, M2-05, ui-contract § 2.8 `provider_figure`), or null when
 * there is nothing to say. Present = final (the task ended and every key settled); absent = not yet or never, which
 * the screen cannot tell apart, so it says nothing. `peer` is the other device already quoted and isolated.
 * - nothing for a task that has not ended (even if a figure is there), nor for a mode A's keys do not pay for (Mode 1);
 * - a figure that is not a valid decimal is "could not be read", never `$0.00`;
 * - B's cost unknown, not final or malformed: "OpenRouter billed {amount}" alone;
 * - both final and valid: both, and the difference when they are not equal. #647 gives no flag and no threshold
 *   (one call's cost is not exposed), so the difference is stated, never called a problem.
 */
export function providerFigureLine(
  task: Pick<TaskView, "mode" | "status" | "usage" | "provider_figure">,
  peer: string | null = null,
): string | null {
  const figure = task.provider_figure;
  if (figure === undefined || figure === null || figure === "") return null;
  if (!isFinished(task.status) || (task.mode !== 2 && task.mode !== 3)) return null;
  if (!isUsd(figure)) return "OpenRouter's figure could not be read";
  const billed = `OpenRouter billed ${usd(figure)}`;
  const u = task.usage;
  const reported = u && u.is_final && u.cost_source !== "unknown" && u.cost_usd && isUsd(u.cost_usd) ? u.cost_usd : null;
  if (reported === null) return billed;
  const line = `${billed}; ${peer ?? "the other device"} reported ${usd(reported)}`;
  // The record must be A's own spend (payer requester): another payer's record is not the same thing as A's keys.
  if (u?.payer !== "requester") return line;
  const diff = usdDifference(figure, reported);
  return diff === "0" ? line : `${line} (difference ${usd(diff)})`;
}

/**
 * The words on a task's status badge: the backend's label for the status,
 * made more exact where the task says what it waits for. `waiting_on` is an
 * open set of codes; one this build doesn't know keeps the status's own label.
 */
export function statusLabel(t: Pick<TaskView, "status" | "status_label" | "waiting_on">): string {
  // A's own hold, in any open state: the model key waits for a re-check of the safety words.
  if (t.waiting_on === "reverify" && !isFinished(t.status)) return "Held: re-check safety words";
  if (t.status === "queued_at_b" && t.waiting_on === "earlier_task") {
    return "Waiting for your earlier task in this conversation";
  }
  return t.status_label;
}

export function modeLabel(mode: number): string {
  if (mode === 1) return "The owner hosts and pays";
  // The adopted names (batonly-ux design/copy/en.json, modes). The spend cap is shown apart, with the limits: the
  // name of a way of paying promises nothing about what a task spends.
  if (mode === 2) return "You pay";
  // With who pays said as for the other two.
  if (mode === 3) return "Runs on this computer (you pay for the AI)";
  return `Mode ${mode}`;
}

/** Files: "12 KB", "3.4 MB". */
export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

/** Sort for the inbox: tasks needing A first, then newest. */
export function inboxOrder(a: TaskView, b: TaskView): number {
  const pri = (t: TaskView) => (tone(t.status) === "attention" && t.status === "needs_answer" ? 0 : 1);
  return pri(a) - pri(b) || b.created_at.localeCompare(a.created_at) || b.local_id.localeCompare(a.local_id);
}

/** Time left until `iso` as "m:ss", or null once it has passed. */
export function countdown(iso: string, now: number = Date.now()): string | null {
  const end = Date.parse(iso);
  if (Number.isNaN(end) || end <= now) return null;
  const s = Math.ceil((end - now) / 1000);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/**
 * Whether a task ended completed with a reply that ends with a question
 * (#182): its last text result, else the agent's last line. The agent asked
 * but ended its turn (OpenClaw always does; Hermes when it leaves out its
 * marker), so the way to answer is a follow-up in the same conversation.
 * Mirrors `TaskView::ended_with_question` in batonly-client.
 */
export function endedWithQuestion(task: TaskView): boolean {
  if (task.state !== "TASK_STATE_COMPLETED") return false;
  const text =
    [...task.artifacts].reverse().find((a) => a.text !== undefined)?.text ??
    [...task.timeline].reverse().find((e) => e.speaker === "agent")?.text;
  if (text === undefined) return false;
  return /[?？؟][\s*_`"')\]”’]*$/u.test(text);
}

/** A device ID, shortened for display: first and last six characters. */
export function shortId(id: string): string {
  return id.length <= 16 ? id : `${id.slice(0, 6)}…${id.slice(-6)}`;
}

/**
 * Whether to show a pairing update: one from a newer session, or a later
 * event of the same session (events of one session arrive in order). The
 * reply to "start" can arrive after the session's first events, so it never
 * replaces a view of its own session.
 */
export function newerPairing<T extends { id: number }>(current: T | null, next: T, isReply: boolean): boolean {
  if (!current) return true;
  if (next.id > current.id) return true;
  return next.id === current.id && !isReply;
}

/** Whether USD decimal `a` is below `b`, exactly (no floats); false if either isn't an amount. */
export function usdBelow(a: string, b: string): boolean {
  if (!isUsd(a) || !isUsd(b)) return false;
  const pico = (x: string) => {
    const [whole = "0", frac = ""] = x.trim().split(".");
    return BigInt(whole || "0") * 10n ** 12n + BigInt((frac + "000000000000").slice(0, 12));
  };
  return pico(a) < pico(b);
}

/**
 * The caps that hold for a task (#230): each field the tighter of A's own
 * (`caps`) and B's (`b_caps`, from B's events). Mirrors
 * `TaskView::effective_caps`: B's can only lower A's, never raise them.
 */
export function effectiveCaps(t: Pick<TaskView, "caps" | "b_caps">): Caps {
  const own = t.caps;
  const b = t.b_caps;
  if (!b) return own;
  const low = (x?: number | null, y?: number | null) => (x == null ? (y ?? undefined) : y == null ? x : Math.min(x, y));
  const spend =
    own.spend_usd == null
      ? (b.spend_usd ?? undefined)
      : b.spend_usd != null && usdBelow(b.spend_usd, own.spend_usd)
        ? b.spend_usd
        : own.spend_usd;
  const out: Caps = {};
  if (spend != null) out.spend_usd = spend;
  const wall = low(own.wall_clock_s, b.wall_clock_s);
  if (wall != null) out.wall_clock_s = wall;
  const turns = low(own.turns, b.turns);
  if (turns != null) out.turns = turns;
  return out;
}

/** The caps B's connector set lower than A asked for, in words ("wall clock"). */
export function capsSetByB(t: Pick<TaskView, "caps" | "b_caps">): string[] {
  const held = effectiveCaps(t);
  const names: string[] = [];
  if (held.spend_usd !== t.caps.spend_usd) names.push("spend");
  if (held.wall_clock_s !== t.caps.wall_clock_s) names.push("wall clock");
  if (held.turns !== t.caps.turns) names.push("turns");
  return names;
}

/**
 * When B's connector stops a running task for its wall-clock cap (ISO), or
 * null when that isn't known yet, no wall-clock cap holds, or the task ended.
 */
export function wallClockEnd(t: Pick<TaskView, "caps" | "b_caps" | "wall_clock_started_at" | "status">): string | null {
  if (isFinished(t.status) || !t.wall_clock_started_at) return null;
  const start = Date.parse(t.wall_clock_started_at);
  const wall = effectiveCaps(t).wall_clock_s;
  if (Number.isNaN(start) || !wall) return null;
  const end = new Date(start + wall * 1000);
  return Number.isNaN(end.getTime()) ? null : end.toISOString();
}

/** Time until `iso` in words ("2 h 5 min"), or null once it has passed. */
export function timeLeft(iso: string, now: number = Date.now()): string | null {
  const end = Date.parse(iso);
  if (Number.isNaN(end) || end <= now) return null;
  const s = Math.ceil((end - now) / 1000);
  return duration(s < 60 ? s : s - (s % 60));
}

// Characters a person can't see but a model reads (#152): format characters
// (Cf: zero-width, joiners, BOM, bidi controls, tag characters…), the other
// default-ignorable code points (variation selectors, Hangul fillers…),
// control characters and the line and paragraph separators. Mirrors
// `batonly_core::text::is_hidden`; tab and line feed are ordinary.
const HIDDEN = /[\p{Cf}\p{Default_Ignorable_Code_Point}\p{Cc}\u2028\u2029]/u;

// CJK unified and compatibility ideographs, as `is_cjk_ideograph`.
const IDEOGRAPH = /[\u{3400}-\u{4DBF}\u{4E00}-\u{9FFF}\u{F900}-\u{FAFF}\u{20000}-\u{2FA1F}\u{30000}-\u{323AF}]/u;
const isHidden = (c: string) => c !== "\t" && c !== "\n" && HIDDEN.test(c);
const isVisible = (c: string | undefined) => c !== undefined && !isHidden(c) && !/\p{White_Space}/u.test(c);
const isLetter = (c: string | undefined) => c !== undefined && /\p{Alphabetic}/u.test(c);
// Counts towards `visible` only if a letter, number, punctuation or symbol;
// marks and code points the engine's tables don't know count as nothing.
// Parity: the JS engine's Unicode tables and the Rust `regex` crate's may be of
// different versions; counting only what a table positively knows as L, N, P
// or S makes either side err towards showing the notice, never hiding it.
const countsAsVisible = (c: string) => /[\p{L}\p{N}\p{P}\p{S}]/u.test(c);
// Emoji bases: an emoji presentation selector after one is not unusual.
const isPictographic = (c: string) => /\p{Extended_Pictographic}/u.test(c);

/**
 * Untrusted text with every invisible character shown as `⟨U+XXXX⟩`, never
 * removed (removing it would show B a task without the hidden part while the
 * agent still reads it), and how many there were. Mirrors
 * `batonly_core::text::reveal_hidden`: ordinary uses are left as they are (a
 * carriage return before a line feed; one presentation selector after a shown
 * character; one common ideographic variation selector, U+E0100 to U+E010F,
 * after a CJK ideograph; one zero-width joiner or non-joiner between shown
 * characters; a soft hyphen between letters). Runs, and ones at an end or next
 * to a space, are escaped. The ones left are counted in `unusual`, except CRLF
 * and U+FE0F after an emoji base (Extended_Pictographic); ideographic variation
 * selectors also in `ivs`. A literal `⟨` or `⟩` is shown as `⟨U+27E8⟩` or
 * `⟨U+27E9⟩` (counted in `brackets`), so text can never pass for one of the
 * markers; whole markers already in the text are kept as they are. `visible` counts letters, numbers, punctuation and
 * symbols (not marks, nor code points the tables don't know).
 */
export function revealHidden(text: string): Revealed {
  let out = "";
  let hidden = 0;
  let unusual = 0;
  let ivs = 0;
  let visible = 0;
  let brackets = 0;
  // What the last character written was: "other" (nothing, whitespace, an
  // escape or a kept joiner), a shown character, or a kept selector.
  let last: { kind: "other" } | { kind: "shown"; c: string } | { kind: "selector" } = { kind: "other" };
  const chars = Array.from(text);
  // Characters of a marker being copied as it is.
  let inMarker = 0;
  chars.forEach((c, i) => {
    const next = chars[i + 1];
    if (inMarker > 0) {
      inMarker -= 1;
      out += c;
      visible += 1;
      last = { kind: "shown", c };
      return;
    }
    if (c === "⟨" || c === "⟩") {
      // The brackets are the markers' own. One that opens a whole marker
      // of the grammar (the connector wrote it: it escapes the other
      // side's brackets before it adds any) is copied with its marker;
      // any other is shown by its code point, so the other side's text
      // can never pass for a marker.
      const marker = c === "⟨" ? markerAt(chars, i) : 0;
      if (marker > 0) {
        inMarker = marker - 1;
        out += c;
        visible += 1;
        last = { kind: "shown", c };
      } else {
        out += `⟨U+${(c.codePointAt(0) ?? 0).toString(16).toUpperCase()}⟩`;
        brackets += 1;
        visible += 1;
        last = { kind: "other" };
      }
      return;
    }
    if (!isHidden(c)) {
      out += c;
      if (/\p{White_Space}/u.test(c)) {
        last = { kind: "other" };
      } else {
        if (countsAsVisible(c)) visible += 1;
        last = { kind: "shown", c };
      }
      return;
    }
    const cp = c.codePointAt(0) ?? 0;
    let keep = false;
    let after: typeof last = { kind: "other" };
    if (c === "\r" && next === "\n") {
      keep = true;
    } else if ((cp === 0xfe0e || cp === 0xfe0f) && last.kind === "shown") {
      keep = true;
      after = { kind: "selector" };
    } else if (cp >= 0xe0100 && cp <= 0xe010f && last.kind === "shown" && IDEOGRAPH.test(last.c)) {
      keep = true;
      after = { kind: "selector" };
    } else if ((cp === 0x200c || cp === 0x200d) && last.kind !== "other" && isVisible(next)) {
      keep = true;
    } else if (cp === 0xad && last.kind === "shown" && isLetter(last.c) && isLetter(next)) {
      keep = true;
    }
    if (keep) {
      out += c;
      const ordinary = c === "\r" || (cp === 0xfe0f && last.kind === "shown" && isPictographic(last.c));
      if (!ordinary) unusual += 1;
      if (cp >= 0xe0100 && cp <= 0xe010f) ivs += 1;
    } else {
      out += `⟨U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟩`;
      hidden += 1;
    }
    last = after;
  });
  return { text: out, hidden, unusual, ivs, visible, brackets };
}

// A whole marker of the grammar: an escaped code point, or a collapsed run
// (ui-contract.md § Hidden-text markers).
const MARKER = /^⟨(?:U\+[0-9A-F]{4,6}|[0-9]+ blank lines|[0-9]+ spaces|[0-9]+ tabs|\+[0-9]+ marks)⟩/u;
/** Longest marker's characters: `⟨` + 20 digits + ` blank lines` + `⟩` is well within it. */
const MARKER_MAX = 40;
// How many characters the marker that starts at `chars[i]` has; 0 when none does.
function markerAt(chars: string[], i: number): number {
  const m = MARKER.exec(chars.slice(i, i + MARKER_MAX).join(""));
  return m ? Array.from(m[0]).length : 0;
}

/** `revealHidden`'s result. */
export interface Revealed {
  text: string;
  /** Characters shown escaped. */
  hidden: number;
  /** Joiners, selectors and soft hyphens left as they are. */
  unusual: number;
  /** How many of `unusual` are ideographic variation selectors. */
  ivs: number;
  /** Letters, numbers, punctuation and symbols. */
  visible: number;
  /** Literal `⟨` and `⟩` of the text shown by their code point (they are seen, so not in `hidden`). */
  brackets: number;
}

/** More than this many kept joiners, selectors and soft hyphens, … */
export const UNUSUAL_MIN = 8;
/** … and more than one per this many visible characters, is more than
 * ordinary text needs (as `Revealed::is_unusual`). */
export const UNUSUAL_PER = 10;
/** More kept ideographic variation selectors than this is unusual at any
 * length (as `UNUSUAL_IVS`). */
export const UNUSUAL_IVS = 8;

/** Whether `r` keeps more joiners, selectors and soft hyphens than ordinary
 * text needs, so they may carry hidden text. */
export function isUnusual(r: { unusual: number; ivs: number; visible: number }): boolean {
  return r.ivs > UNUSUAL_IVS || (r.unusual > UNUSUAL_MIN && r.unusual * UNUSUAL_PER > r.visible);
}

// Characters that draw nothing but aren't white space to Unicode (the Hangul
// fillers, the Braille blank), as `notices::is_filler`.
const FILLER = /[\u115F\u1160\u3164\uFFA0\u2800]/u;
// The general combining marks, as `notices::is_stacking_mark`.
const STACKING_MARK = /[\u0300-\u036F\u0483-\u0489\u1AB0-\u1AFF\u1DC0-\u1DFF\u20D0-\u20FF\uFE20-\uFE2F]/u;
/** Most stacking marks shown in a row (as `notices::MARKS_MAX`). */
export const MARKS_MAX = 2;
const isSpace = (c: string) => /\p{White_Space}/u.test(c) || FILLER.test(c);

/**
 * A name or line the other side chose, as one plain line of at most `max`
 * characters: nothing invisible, white space runs as one space, at most
 * `MARKS_MAX` stacking marks on a character, `…` where it was cut. Mirrors
 * `notices::plain`. For names, descriptions and labels only: a task's text
 * is never shortened this way (`approvalRequest` in lib/approval.ts).
 */
export function plainLine(s: string | null | undefined, max: number): string {
  let out = "";
  let kept = 0;
  let space = false;
  let marks = 0;
  for (const c of Array.from(s ?? "")) {
    if (isSpace(c)) {
      space = true;
      continue;
    }
    if (isHidden(c)) continue;
    if (STACKING_MARK.test(c)) {
      marks += 1;
      if (marks > MARKS_MAX || kept === 0 || space) continue;
    } else {
      marks = 0;
    }
    const needed = (space && kept > 0 ? 1 : 0) + 1;
    if (kept + needed > max) return max > 0 ? `${Array.from(out).slice(0, max - 1).join("").trimEnd()}…` : "";
    if (space && kept > 0) out += " ";
    space = false;
    out += c;
    kept += needed;
  }
  return out;
}

/**
 * After a trust decision (pairing, a re-check, an approval) was not
 * confirmed in the system dialog the app shows for it (AD-09): the
 * command's code `not_confirmed`.
 */
export const NOT_CONFIRMED = "Not confirmed in the system dialog, so nothing changed. You can try again.";

/**
 * After Cancel in a six-word box (the pairing window, the friend's check box
 * and the owner's check box: C49 part 5, Dee). The other boxes keep
 * `NOT_CONFIRMED`.
 */
export const CANCELLED_IN_BOX = "You pressed Cancel, so nothing was changed. Answer again when you are ready.";

/** A six-word box answered yes before the words could be read (`confirm_too_fast`; Dee). */
export const SIX_WORDS_TOO_FAST =
  "You answered before the six words could be read, so it didn't count. Nothing was changed. Read them, then answer again.";
/** A six-word box left open too long (`confirm_timed_out`; Dee). */
export const SIX_WORDS_TIMED_OUT =
  "The question was left open too long, so it didn't count. Nothing was changed. Close it if it is still open, then answer again.";

/** `confirmRefusal` for a six-word box: its Cancel and its own limits read Dee's lines. */
export function sixWordsRefusal(code: string): string | null {
  switch (code) {
    case "not_confirmed":
      return CANCELLED_IN_BOX;
    case "confirm_too_fast":
      return SIX_WORDS_TOO_FAST;
    case "confirm_timed_out":
      return SIX_WORDS_TIMED_OUT;
    default:
      return confirmRefusal(code);
  }
}

/** The same, when its yes came too soon after it appeared to count (the code `confirm_too_fast`). */
export const CONFIRM_TOO_FAST =
  "The system dialog was answered too soon after it appeared, so it didn't count. Nothing changed. Read it, then try again.";

/** When another of the app's system dialogs is open (the code `dialog_open`): nothing was asked. */
export const DIALOG_OPEN = "Another confirmation is open. Answer it first, then try again.";

/** The same decision was answered no a moment ago (the code `confirm_wait`): nothing was asked. */
export const CONFIRM_WAIT = "Wait a moment before asking again.";

/** The system dialog was given up after a while (the code `confirm_timed_out`): an answer given later changes nothing. */
export const CONFIRM_TIMED_OUT =
  "That confirmation timed out; nothing changed. Close the system dialog if it is still open, then try again.";

/** The words for a refused trust decision's code (or a dialog the app couldn't open), or null for another code. */
export function confirmRefusal(code: string): string | null {
  switch (code) {
    case "not_confirmed":
      return NOT_CONFIRMED;
    case "confirm_too_fast":
      return CONFIRM_TOO_FAST;
    case "dialog_open":
      return DIALOG_OPEN;
    case "confirm_wait":
      return CONFIRM_WAIT;
    case "confirm_timed_out":
      return CONFIRM_TIMED_OUT;
    default:
      return null;
  }
}

/** Most characters of a device's or an agent's name on screen. */
export const NAME_MAX = 40;
/** Most characters of an agent's description on screen. */
export const DESCRIPTION_MAX = 300;

/** A device's, agent's or skill's name as shown: plain, short, never empty. */
export function shownName(name: string | null | undefined, fallback: string): string {
  return plainLine(name, NAME_MAX) || fallback;
}

// Every character that can pass for a double quotation mark, and every one
// that can pass for a single one (two of those side by side, or with only
// white space between them, read as a double).
const DOUBLE_QUOTES =
  /["“”„‟«»＂〝〞〟❝❞❠″‴⁗‶‷ʺ˝ˮ˶״⹂〃\u00A8\u02F5\u05F2\u1425\u309B\uFF9E\u{1F676}-\u{1F678}]/gu;
const SINGLE_QUOTE = "['‘’‚‛′‵ʹʼʻˈˊˋ`´＇׳❛❜\\u02BD\\uA78C\\u2039\\u203A\\u0384\\u055A\\u1FFD\\u1FEF\\u1FBF\\u07F4\\u07F5\\uFF40]\\p{M}*";
const SINGLE_QUOTES = new RegExp(`${SINGLE_QUOTE}(?:\\p{White_Space}*${SINGLE_QUOTE})+`, "gu");
// Single marks that compatibility normalisation would take apart into a space and an accent.
const SPACING_ACCENTS = /[\u00B4\u0384\u1FFD]/gu;
const foldQuotes = (s: string) => s.replace(DOUBLE_QUOTES, "'").replace(SINGLE_QUOTES, "'");

/**
 * A name the other side chose, plain, at most `max` characters, and with
 * nothing left in it that can close a quotation: a double quotation mark of
 * any kind becomes one `'`, and so does a run of single ones. The marks are
 * folded as they came, then again once the name is in its compatibility
 * form (NFKC: full-width and other styled forms of a mark become the mark)
 * and plain (`plainLine`: nothing invisible is left between two marks).
 */
export function unquotable(name: string | null | undefined, max: number): string {
  const folded = foldQuotes(name ?? "").replace(SPACING_ACCENTS, "'");
  return foldQuotes(plainLine(folded.normalize("NFKC"), max));
}

/**
 * The other person's device as the window names it wherever it speaks of
 * it: always `Device “name”`, the name plain, short and unable to close
 * its own quotes (`unquotable`). So a device named like the app's own
 * words ("Batonly", "Your agent") never reads as them.
 */
export function quotedDevice(name: string | null | undefined, unnamed: string = "A paired device"): string {
  const n = unquotable(name, NAME_MAX);
  return n ? `Device “${n}”` : unnamed;
}

/**
 * A name the other side chose (an agent's, a skill's), for a sentence of
 * the app's own: `“Writer”`, plain, short and unable to close its own
 * quotes, as `quotedDevice`. The page says what it names in its own words
 * before it (`agent “Writer”`) and sets it apart from the sentence. Null
 * when nothing of the name can be shown.
 */
export function quotedName(name: string | null | undefined): string | null {
  const n = unquotable(name, NAME_MAX);
  return n ? `“${n}”` : null;
}

/** Most characters of a file's name on screen. */
export const FILE_NAME_MAX = 60;
// Of those, how many are the name's end, where its kind is.
const FILE_NAME_END = 16;

/**
 * A file's name the other side chose (a result's), as shown: `“notes.md”`,
 * plain and unable to close its own quotes, as `quotedName`. A long name
 * keeps its end as well as its start, since the end says what kind of file
 * it is. `unnamed` is said for a name with nothing to show.
 */
export function quotedFile(name: string | null | undefined, unnamed: string = "A file with no name"): string {
  const chars = Array.from(unquotable(name, 1024));
  if (chars.length === 0) return unnamed;
  if (chars.length <= FILE_NAME_MAX) return `“${chars.join("")}”`;
  const start = chars.slice(0, FILE_NAME_MAX - FILE_NAME_END - 1).join("").trimEnd();
  return `“${start}…${chars.slice(-FILE_NAME_END).join("").trimStart()}”`;
}

/**
 * The other person's agent as the window names it wherever it speaks of
 * it: always `Agent “name”`, as `quotedDevice` names a device, so an agent
 * named like the app's own words never reads as them. `unnamed` is said for
 * an agent without a name that can be shown.
 */
export function quotedAgent(name: string | null | undefined, unnamed: string = "An agent"): string {
  const n = quotedName(name);
  return n ? `Agent ${n}` : unnamed;
}

/** The agent runtimes Batonly knows, by their own names. */
const RUNTIMES = new Map<string, string>([
  ["openclaw", "OpenClaw"],
  ["hermes", "Hermes"],
]);

/**
 * An agent's runtime as the other side's card names it: a known one by its
 * own name ("OpenClaw"), any other plain, short and quoted (`quotedName`),
 * so it can't read as the app's own words. Null for nothing to show.
 */
export function runtimeLabel(runtime: string | null | undefined): string | null {
  return RUNTIMES.get((runtime ?? "").trim().toLowerCase()) ?? quotedName(runtime);
}

// Characters that look like Latin letters or digits, and the looser folds
// applied after case (lookalike.json, generated from Unicode's
// confusables.txt by scripts/gen-lookalike.py; Rust reads the same file).
const LOOK_ALIKE: Record<string, string> = lookalike.map;
const LOOK_ALIKE_EXTRA: Record<string, string> = lookalike.extra;
// Any single quotation mark, as `'`: names that differ only in which one they use are the same name.
const ANY_SINGLE_QUOTE = new RegExp(SINGLE_QUOTE, "gu");
// The stacking marks dropped after NFD (`notices::is_stacking_mark`):
// combining diacritics and their extensions. Not every mark: a vowel sign
// or a voicing mark changes the letter.
const STACKING_MARKS = /[\u0300-\u036F\u0483-\u0489\u1AB0-\u1AFF\u1DC0-\u1DFF\u20D0-\u20FF\uFE20-\uFE2F]/gu;
const fold = (s: string, table: Record<string, string>) => Array.from(s, (c) => table[c] ?? c).join("");

/**
 * What two names are compared by (AD-03): as shown, quoted by the shared
 * rule (`unquotable`: compatibility forms and quotation marks folded),
 * without accents (stacking marks, after NFD), with letters of
 * any script that look like Latin ones taken as those (UTS #39's
 * confusables, Latin targets only), without case, and with a few looser
 * folds (`i`, `l`, `1`; `o`, `0`; `rn` is `m`). Folds more than it must:
 * a pair it takes for the same name is only flagged, with the device IDs
 * shown. Rust has the same rule (`notices::name_key`), tested against the
 * same pairs (namekey.fixtures.json).
 */
export function nameKey(name: string | null | undefined): string {
  const quoted = unquotable(name, NAME_MAX).replace(ANY_SINGLE_QUOTE, "'");
  const bare = quoted.normalize("NFD").replace(STACKING_MARKS, "");
  const once = fold(bare, LOOK_ALIKE).toLowerCase();
  const twice = fold(once, LOOK_ALIKE).toLowerCase();
  return fold(twice, LOOK_ALIKE_EXTRA).replace(/rn/g, "m").replace(/vv/g, "w");
}

/** The device an agent belongs to: an agent's key is `<device ID>/<agent ID>`. */
export function deviceOf(agentKey: string): string {
  return agentKey.split("/")[0] ?? "";
}

/**
 * The device IDs whose name another device in `devices` also uses (as
 * `nameKey` compares them). A name is chosen on the other device, so two
 * can be the same: the app then says so and shows the IDs.
 */
export function sharedNames(devices: { id: string; name: string | null | undefined }[]): Set<string> {
  const ids = new Map<string, Set<string>>();
  for (const d of devices) {
    const k = nameKey(d.name);
    if (!k) continue;
    ids.set(k, (ids.get(k) ?? new Set()).add(d.id));
  }
  const out = new Set<string>();
  for (const group of ids.values()) if (group.size > 1) for (const id of group) out.add(id);
  return out;
}

// --- Hidden-text markers (docs/dev/ui-contract.md § Hidden-text markers) ---
// The same grammar as the connector's (`batonly_core::text::collapse_runs`),
// applied again here to whatever the connector sent, so nothing of a request
// is out of sight without a marker even if the connector's text had none.

/** One run shown as a marker, as codes; the words for notes about it are `collapsedWords`. */
export type Collapsed = CollapsedRun;

// Blank glyphs: characters that draw as blank without being white space
// (the Hangul fillers, the Braille blank, private-use code points
// U+E000 to U+F8FF and planes 15 and 16, noncharacters, and the code
// points of the planes nothing is assigned in, 4 to 13), as
// `text::is_blank_glyph`. Other unassigned code points are not taken as
// blank: a newer Unicode may have put a letter there.
const BLANK_GLYPH = /[\u115F\u1160\u3164\uFFA0\u2800\uE000-\uF8FF\uFDD0-\uFDEF\u{40000}-\u{DFFFF}\u{F0000}-\u{10FFFF}]/u;
const isBlankGlyph = (c: string) => BLANK_GLYPH.test(c) || ((c.codePointAt(0) ?? 0) & 0xfffe) === 0xfffe;
// A combining mark, or one of U+1AB0 to U+1AFF whose newest marks the
// engine's tables may not know yet, as `text::is_mark`.
const isMark = (c: string) => {
  const cp = c.codePointAt(0) ?? 0;
  return (cp >= 0x1ab0 && cp <= 0x1aff) || /\p{M}/u.test(c);
};
// Shows something a reader sees: not white space, not a blank glyph, not
// a combining mark, not a character that draws nothing (`text::shows`).
// A code point the engine's tables don't know shows, so a newer Unicode's
// letters are never taken for blank. A line without such a character is
// blank, and only one ends a run of white space.
const shows = (c: string) => !(/\p{White_Space}/u.test(c) || isBlankGlyph(c) || isMark(c) || isHidden(c));
const isBlankSpace = (c: string) => /\p{White_Space}/u.test(c) || isBlankGlyph(c);

/** Most marks of a script's own (not the stacking ones) shown in a row in a request: more than writing needs. */
export const SCRIPT_MARKS_MAX = 4;

/** More blank lines in a row than this are shown as one marker line. */
export const BLANK_LINES_KEPT = 2;
/** White space in a row within a line that is wider than this many columns is shown as a marker. */
export const SPACES_KEPT = 16;
/** Columns a tab is taken to be: the most it can draw (the window's text has `tab-size: 8`). */
export const TAB_COLUMNS = 8;
/**
 * Columns a row of the approval text is taken to hold: fewer than the
 * window shows, so rows are never undercounted. A wide character (CJK,
 * Hangul, full-width forms, emoji) counts as two columns and a tab as
 * `TAB_COLUMNS`, each the most it can take.
 */
export const ROW_CHARS = 60;
/** A request of more rows than this is long: it is opened in full before it can be approved. */
export const FOLD_ROWS = 12;
/** Rows of a long request shown before it is opened. */
export const PREVIEW_ROWS = 6;

/** A text laid out for the approval window (`layOut`). */
export interface LaidOut {
  /** The whole text; every blank or white space run and mark stack that was shortened has a marker in its place. */
  text: string;
  /** The first rows, for a long request before it is opened. */
  preview: string;
  /** More than `FOLD_ROWS` rows: shown in full only once opened. */
  long: boolean;
  /** Lines and characters of the text as the agent gets it. */
  lines: number;
  chars: number;
  /** Rows the whole text takes, at least. */
  rows: number;
  /** Rows not in `preview`. */
  moreRows: number;
  /** Blank lines, white space characters and stacked marks shown as markers. */
  blankLines: number;
  spaces: number;
  marks: number;
  /** The same markers as codes, in the order they stand in `text`. */
  collapsed: Collapsed[];
}

// Single characters drawn many columns wide: the Arabic ligature block's
// word-long forms (U+FDF0 to U+FDFD), cuneiform, and the long dashes.
const VERY_WIDE = /[ﷰ-﷽⸺⸻\u{12000}-\u{1254F}]/u;
/** Columns one of those is taken to be. */
export const VERY_WIDE_COLUMNS = 12;
// Columns a character takes, at most: a tab up to `TAB_COLUMNS`, a wide
// character (CJK, Hangul, full-width forms, emoji) two, a very wide one
// `VERY_WIDE_COLUMNS`. A floor only: what a glyph really takes is the
// font's business, which is why the window also measures what it drew.
const width = (c: string) =>
  c === "\t" ? TAB_COLUMNS : VERY_WIDE.test(c) ? VERY_WIDE_COLUMNS : (c.codePointAt(0) ?? 0) >= 0x1100 ? 2 : 1;
const rowsOf = (line: string) => Math.max(1, Math.ceil(Array.from(line).reduce((n, c) => n + width(c), 0) / ROW_CHARS));

/**
 * Columns a character counts for in a white space run, as the contract
 * has them: a tab `TAB_COLUMNS`, a very wide character `VERY_WIDE_COLUMNS`,
 * a combining mark none, any other from U+1100 on two, the rest one.
 */
export function columns(c: string): number {
  if (c === "\t") return TAB_COLUMNS;
  if (VERY_WIDE.test(c)) return VERY_WIDE_COLUMNS;
  if (isMark(c)) return 0;
  return (c.codePointAt(0) ?? 0) >= 0x1100 ? 2 : 1;
}

// `U+XXXX` for each distinct character other than a line break, in code point order.
function codePoints(chars: string[]): string[] {
  const cps = new Set<number>();
  for (const c of chars) if (c !== "\n" && c !== "\r") cps.add(c.codePointAt(0) ?? 0);
  return [...cps].sort((x, y) => x - y).map((cp) => `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`);
}

const run = (kind: Collapsed["kind"], chars: string[], count: number = chars.length): Collapsed => {
  const code_points = codePoints(chars);
  return code_points.length > 0 ? { kind, count, code_points } : { kind, count };
};

/** The marker that stands in the text for a run: the contract's grammar, the same in every view. */
export function markerText(c: Pick<Collapsed, "kind" | "count">): string {
  switch (c.kind) {
    case "blank_lines":
      return `⟨${c.count} blank lines⟩`;
    case "spaces":
      return `⟨${c.count} spaces⟩`;
    case "tabs":
      return `⟨${c.count} tabs⟩`;
    case "marks":
      return `⟨+${c.count} marks⟩`;
  }
}

/**
 * A marker's code in words, for the note next to a request: what the run
 * was and, where it says something, the code points it was made of
 * ("120 spaces (U+00A0)"; plain spaces and tabs need none).
 */
export function collapsedWords(c: Collapsed): string {
  const n = c.count;
  const made = (c.code_points ?? []).filter((p) => p !== "U+0020" && !(c.kind === "tabs" && p === "U+0009"));
  const of = made.length > 0 ? ` (${made.join(", ")})` : "";
  switch (c.kind) {
    case "blank_lines":
      return `${n} blank ${n === 1 ? "line" : "lines"}${of}`;
    case "spaces":
      return `${n} ${n === 1 ? "space" : "spaces"}${of}`;
    case "tabs":
      return `${n} ${n === 1 ? "tab" : "tabs"}${of}`;
    case "marks":
      return `${n} more stacked ${n === 1 ? "mark" : "marks"}${of}`;
  }
}

/**
 * Marker codes as one count per kind, in the order blank lines, spaces,
 * tabs, marks, each with every code point its runs held.
 */
export function collapsedTotals(runs: Collapsed[]): Collapsed[] {
  const out: Collapsed[] = [];
  for (const kind of ["blank_lines", "spaces", "tabs", "marks"] as const) {
    const of = runs.filter((r) => r.kind === kind);
    if (of.length === 0) continue;
    const cps = [...new Set(of.flatMap((r) => r.code_points ?? []))].sort(
      (x, y) => Number.parseInt(x.slice(2), 16) - Number.parseInt(y.slice(2), 16),
    );
    const count = of.reduce((n, r) => n + r.count, 0);
    out.push(cps.length > 0 ? { kind, count, code_points: cps } : { kind, count });
  }
  return out;
}

// A run that keeps its characters: each combining mark in a row past the
// limit (a stacking mark past `MARKS_MAX`, any other past
// `SCRIPT_MARKS_MAX`) is left out, and `⟨+N marks⟩` follows the row.
function layOutMarks(chars: string[], collapsed: Collapsed[]): string {
  let out = "";
  let marks = 0;
  let dropped: string[] = [];
  const endRow = () => {
    if (dropped.length > 0) {
      const c = run("marks", dropped);
      out += markerText(c);
      collapsed.push(c);
      dropped = [];
    }
  };
  for (const c of chars) {
    if (isMark(c)) {
      marks += 1;
      if (marks > (STACKING_MARK.test(c) ? MARKS_MAX : SCRIPT_MARKS_MAX)) dropped.push(c);
      else out += c;
      continue;
    }
    endRow();
    marks = 0;
    out += c;
  }
  endRow();
  return out;
}

// One line that is not blank, with its long white space runs and mark rows
// as markers. A run of characters that don't show (white space, blank
// glyphs, combining marks) ends only at a character that shows: a mark or
// a blank glyph inside it does not break it.
function layOutLine(line: string, collapsed: Collapsed[]): string {
  const cr = line.endsWith("\r") ? "\r" : "";
  const chars = Array.from(cr ? line.slice(0, -1) : line);
  let out = "";
  let i = 0;
  while (i < chars.length) {
    const c = chars[i] ?? "";
    if (shows(c)) {
      out += c;
      i += 1;
      continue;
    }
    let j = i;
    while (j < chars.length && !shows(chars[j] ?? "")) j += 1;
    const quiet = chars.slice(i, j);
    // By the columns its white space and blank glyphs draw, so a few tabs count as the space they take.
    const wide = quiet.filter(isBlankSpace).reduce((n, c) => n + columns(c), 0);
    if (wide > SPACES_KEPT) {
      const marker = run(quiet.every((q) => q === "\t") ? "tabs" : "spaces", quiet);
      out += markerText(marker);
      collapsed.push(marker);
    } else {
      out += layOutMarks(quiet, collapsed);
    }
    i = j;
  }
  return out + cr;
}

/**
 * The first rows of `text` (already laid out), at most `rows` of them: for
 * a long request before it is opened. A line of more rows than are left is
 * cut where they end, with `…`. `used` is how many rows that took.
 */
export function firstRows(text: string, rows: number): { text: string; used: number } {
  const shown: string[] = [];
  let used = 0;
  for (const line of text.split("\n")) {
    const r = rowsOf(line);
    if (used + r > rows) {
      // A line of many rows: its start, up to the rows that are left.
      const room = (rows - used) * ROW_CHARS;
      let cut = "";
      let w = 0;
      for (const c of Array.from(line)) {
        if (w + width(c) > room) break;
        cut += c;
        w += width(c);
      }
      if (cut) {
        shown.push(`${cut}…`);
        used = rows;
      }
      break;
    }
    shown.push(line);
    used += r;
  }
  return { text: shown.join("\n"), used };
}

/**
 * A's text laid out so that nothing of it is out of sight without a mark
 * saying so (audit CN-02), by the contract's grammar (ui-contract.md §
 * Hidden-text markers). Nothing is dropped silently: more than
 * `BLANK_LINES_KEPT` blank lines in a row (lines with no character that
 * shows) become one line `⟨N blank lines⟩`; within a line, a kept blank
 * line included, a run of
 * characters that don't show whose white space and blank glyphs are wider
 * than `SPACES_KEPT` columns becomes `⟨N spaces⟩` (`⟨N tabs⟩` when all are
 * tabs); in any other run, combining marks in a row beyond `MARKS_MAX` (a
 * script's own marks: `SCRIPT_MARKS_MAX`) are left out and `⟨+N marks⟩`
 * follows. `collapsed` lists the markers as codes. A text of more than
 * `FOLD_ROWS` rows is `long`: the window shows `preview` and how much more
 * there is, and approving waits until the whole text was opened. The rows
 * are a count from the text, so a floor: the window also measures the
 * height it drew (`drawnTall`) and takes the request as long when either
 * says so. `text` is already escaped by `revealHidden`.
 */
export function layOut(text: string): LaidOut {
  const collapsed: Collapsed[] = [];
  const source = text.split("\n");
  const out: string[] = [];
  let blank: string[] = [];
  const endBlank = () => {
    if (blank.length > BLANK_LINES_KEPT) {
      const c = run("blank_lines", blank.flatMap((l) => Array.from(l)), blank.length);
      out.push(markerText(c));
      collapsed.push(c);
    } else {
      // Kept (2 or fewer in a row), but not verbatim: the white space and
      // combining mark rules apply to each as to any other line (the
      // contract's wording), so a kept blank line of thousands of U+00A0
      // or U+2800 shows as `⟨N spaces⟩`, and one of marks on nothing as
      // its first marks and `⟨+N marks⟩`.
      out.push(...blank.map((l) => layOutLine(l, collapsed)));
    }
    blank = [];
  };
  for (const line of source) {
    if (!Array.from(line).some(shows)) {
      blank.push(line);
      continue;
    }
    endBlank();
    out.push(layOutLine(line, collapsed));
  }
  endBlank();
  const rows = out.reduce((n, l) => n + rowsOf(l), 0);
  const long = rows > FOLD_ROWS;
  const whole = out.join("\n");
  const first = firstRows(whole, PREVIEW_ROWS);
  const total = (...kinds: Collapsed["kind"][]) =>
    collapsed.filter((c) => kinds.includes(c.kind)).reduce((n, c) => n + c.count, 0);
  return {
    text: whole,
    preview: long ? first.text : whole,
    long,
    lines: source.length,
    chars: Array.from(text).length,
    rows,
    moreRows: long ? rows - first.used : 0,
    blankLines: total("blank_lines"),
    spaces: total("spaces", "tabs"),
    marks: total("marks"),
    collapsed,
  };
}

/**
 * Whether the text drawn in `el` is taller than `FOLD_ROWS` of its lines,
 * from the element's own measures (its content's height against its line
 * height): what characters can't say, since a glyph's size is the font's.
 * True when that can't be measured (no layout, no line height in pixels):
 * a request that can't be shown to fit is taken as long.
 */
export function drawnTall(el: HTMLElement): boolean {
  let style: CSSStyleDeclaration;
  try {
    style = getComputedStyle(el);
  } catch {
    return true;
  }
  const px = (v: string) => (v.trim().endsWith("px") ? Number.parseFloat(v) : Number.NaN);
  const line = px(style.lineHeight);
  const pad = px(style.paddingTop) + px(style.paddingBottom);
  const height = el.scrollHeight;
  if (!(line > 0) || !(pad >= 0) || !(height > 0)) return true;
  // Half a line of slack for rounding; never a whole row.
  return height - pad > line * FOLD_ROWS + line / 2;
}
