// The reply check (#846), desktop side: wording hooks only, landing dark.
//
// B's connector will check each reply before it is sent and withhold one that copies a shared
// skill. Until it does, none of the fields below is ever set, so every function here returns
// null / [] and nothing renders. The words are the wording catalogue's (`reply_check.*`); these are
// the neutral placeholders until it has its own. Nothing here reads or shows a skill's text: only
// counts, flags and a class code.

import type { ReplyCheckTask } from "./types";

/**
 * The claim for an agent's card, approved by Sam 30 Nov 2026. Mode 1 only: Mode 2 makes no claim
 * until A's provider account is checked (plan-846 Q-M2), and Mode 3 copies skill files by design.
 */
export const REPLY_CHECK_CLAIM =
  "Replies are checked before they are sent. A reply that copies a skill's text word for word, or contains one of its codes as written, is withheld. " +
  "This check can be evaded: a requester can still learn a skill's content from answers that reword, translate, re-encode or split it. " +
  "Do not put passwords or keys in a shared skill.";

/**
 * The claim to show for `mode`, or null. Shown only in Mode 1 and only when B reports the check is
 * active (`active`); the desktop gets no such report yet, so every caller passes false today and
 * the claim stays hidden. Never worded as "the skill never leaves".
 */
export function replyCheckClaim(mode: number, active: boolean): string | null {
  return mode === 1 && active === true ? REPLY_CHECK_CLAIM : null;
}

/** The classes this build words; any other string reads as `other`. */
export const REPLY_CLASSES = ["secret", "verbatim", "squeezed", "fingerprint", "ledger", "unavailable"] as const;

/** A class code as shown: itself when known, else `other`. */
export function replyClass(c: string | undefined | null): string {
  return (REPLY_CLASSES as readonly string[]).includes(c ?? "") ? (c as string) : "other";
}

/**
 * The line for a task's detail: enforced ("a reply was withheld") or audit-only ("a reply would have
 * been withheld"); null when neither field is set, which is every task until the check reports.
 */
export function replyCheckTaskNote(t: ReplyCheckTask | null | undefined): string | null {
  if (!t) return null;
  const why = t.reply_withheld_class === undefined ? "" : ` (${replyClass(t.reply_withheld_class)})`;
  if (t.reply_withheld === true) return `A reply was withheld${why}. It was not delivered.`;
  if (t.reply_would_withhold === true) return `A reply would have been withheld${why}. It was delivered.`;
  return null;
}

/**
 * The lines for an approval: how many of this requester's replies were withheld in the last 24
 * hours, and the repeat-pause reason. Empty when both are absent or zero. A count that isn't a
 * positive whole number is ignored.
 */
export function replyCheckApprovalNotes(
  a: { requester_withheld_24h?: number; reply_check_repeat?: boolean } | null | undefined,
): string[] {
  const out: string[] = [];
  const n = a?.requester_withheld_24h;
  if (typeof n === "number" && Number.isInteger(n) && n > 0) {
    out.push(`${n} ${n === 1 ? "reply" : "replies"} to this person ${n === 1 ? "was" : "were"} withheld in the last 24 hours.`);
  }
  if (a?.reply_check_repeat === true) {
    out.push("Replies to this person were withheld repeatedly, so their tasks now ask you first.");
  }
  return out;
}
