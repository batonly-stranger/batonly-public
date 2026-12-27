// The words for pairing v2 (commit-then-reveal six words) and for checking
// the six words of an existing connection again (ui-contract.md § 2.2,
// § 2.9.1; pairing.md § Re-verifying an existing pair). The backend sends
// codes; the sentences are written here. Pure helpers, tested in
// reverify.test.ts and friendWords.test.ts.
//
// C49 part 5 (Dee, 15 Dec): these are the words of the Batonly app of a
// person who uses someone else's agent. No sentence carries a name: a name
// the other device sent is not the owner's first name, so the other person
// is always "your friend" ("Your friend" at a sentence's start, "your
// friend's side", "your friend's agent").

import { asIpcError } from "./billing";
import { isFinished, NOT_CONFIRMED, sixWordsRefusal } from "./format";
import type { PairingView, PeerView, ReverifyStage, ReverifyView, TaskView } from "./types";

/** How long the other person has to answer a request, and how long a request waits here. */
export const ANSWER_MINUTES = 15;
/** How many requests a device shows from one other device in a day. */
export const REQUESTS_PER_DAY = 3;

/**
 * How a pair's words were made, as a number to show and compare. A backend
 * that doesn't say (or says something that isn't a version) is read as the
 * old way, 1: never as today's.
 */
export function codeVersion(version: number | null | undefined): number {
  return typeof version === "number" && Number.isInteger(version) && version > 0 ? version : 1;
}

/** The label over the six words (no version: C49 part 5). */
export function wordsLabel(): string {
  return "Six words";
}

// ---------- pairing ----------

/** The sentence under the six words at the compare step of pairing, both roles (C49 part 5, Dee). */
export const COMPARE_WORDS =
  "Read these six words to each other. Are they the same, in the same order? If you say they are different, connecting ends and a new link is needed.";

type Failed = Extract<PairingView, { stage: "failed" }>;

/** Where the person reading made the link (`show`) and where they opened it (`join`) read differently. */
type Role = Failed["role"];
type Words = string | Record<Role, string>;

const PAIR_FAILED: Record<string, Words> = {
  "pair.link_leaked": {
    join: "This link was opened on more than one device, so nobody was let in. Ask your friend for a new link.",
    show: "This link was opened on more than one device, so nobody was let in. Copy a new invite link and send it only to the person you mean.",
  },
  "pair.bad_commitment":
    "The check on your friend's side didn't pass, so no six words were shown and you were not let in. Ask your friend for a new link.",
  "pair.reveal_timeout": "Your friend's side didn't finish in time, so you were not let in. Ask your friend for a new link.",
  "pair.link_used": "This computer has already used this link, and a link works once. Ask your friend for a new link.",
  "pair.already_paired":
    "This computer already has a connection to your friend's agent, finished or not. Nothing was changed. Open “Devices”, remove it there, then open the link again.",
  pair_cancelled: "You cancelled. Nothing was changed.",
  answer_mismatch: {
    join: "This link couldn't be checked, so nothing was opened. Ask your friend for a new one.",
    show: "The answer to this link couldn't be checked, so nobody was let in. Copy a new invite link.",
  },
  link_expired_or_used: "This link has run out or was already used. Ask your friend for a new one.",
  self_mismatch:
    "You said the six words were different, so you were not let in and nothing was shared. Tell your friend, and ask for a new link.",
  session_limit: "This took more than half an hour, so it was stopped. Start again.",
  start_failed: "Batonly couldn't start this. Check your internet connection, then try again.",
  identity_error:
    "Batonly couldn't read its own key on this computer. Restart Batonly. If it keeps happening, tell us with Send feedback in Settings.",
  key_rotation_running:
    "This computer is in the middle of changing its key, so a link can't be opened until that is finished. Finish or discard the key change, then try again.",
  internal: "Batonly ran into a problem of its own. Try again.",
  peer_mismatch: {
    join: "Your friend said the six words were different, so you were not let in and nothing was shared. Ask your friend for a new link.",
    show: "Your friend said the six words were different, so nobody was let in and nothing was shared. Copy a new invite link and send it another way.",
  },
  peer_gave_up: "Your friend stopped waiting. Start again when you are both ready.",
  peer_cancelled: "Your friend cancelled. Nothing was changed.",
};

const OLDER_LINK =
  "This link was made by an older version of Batonly. Ask your friend to update Batonly, then send a new link.";
const NEWER_LINK = "This link needs a newer version of Batonly. Update Batonly, then open the link again.";
const OTHER_VERSION_LINK =
  "This link was made by a different version of Batonly. Update Batonly on both computers, then ask your friend for a new link.";

/** A failure with a code this build has no words for (the set is open). */
export const PAIR_DID_NOT_FINISH = "It didn't finish, and you were not let in. Ask your friend for a new link.";

/**
 * Why pairing ended without a connection, always in this app's words, from
 * the backend's `code` and `params` (ui-contract § 2.2): the backend's
 * sentence is never shown, and no name is. A code this build doesn't know
 * reads as "didn't finish". The person who made the link (`role` "show")
 * and the one who opened it read their own form where the two differ.
 */
export function pairFailedText(view: Pick<Failed, "code" | "params" | "role">): string {
  const code = view.code;
  const params = (view.params ?? {}) as Record<string, unknown>;
  if (code === "pair.unsupported_version") {
    if (params.older === true) return OLDER_LINK;
    if (params.older === false) return NEWER_LINK;
    return OTHER_VERSION_LINK;
  }
  if (code === "relay_unreachable") {
    // No server name (C49 part 5).
    return "Batonly can't connect right now. Check your internet connection, then try again.";
  }
  if (code === "pair_timeout") {
    // Showing the invite: nobody opened it in time, or the device that did stopped answering. Joining: it went quiet.
    return view.role === "show"
      ? "It took too long and was stopped. Ask your friend for a new link."
      : "Your friend's side stopped answering. Ask your friend for a new link.";
  }
  if (code === "save_failed") {
    // Showing: the other device may have saved this one already. Joining: nothing was saved on either side.
    return params.role === "join"
      ? "The six words were the same, but Batonly couldn't save that on this computer, so you were not let in. Check that the disk isn't full, then try again."
      : "The six words were the same, but Batonly couldn't save that on this computer, so you are not let in here. Your friend's side may still list you: ask your friend to remove you and send a new link.";
  }
  if (typeof code !== "string" || !Object.hasOwn(PAIR_FAILED, code)) return PAIR_DID_NOT_FINISH;
  const words = PAIR_FAILED[code];
  if (words === undefined) return PAIR_DID_NOT_FINISH;
  return typeof words === "string" ? words : words[view.role === "show" ? "show" : "join"];
}

// ---------- the devices list ----------

/** A date from the backend as the list shows it; null when it is empty or can't be read. */
export function shownDate(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : d.toLocaleDateString();
}

/**
 * The pair was verified with the old kind of safety words: a re-check is
 * offered, nothing is blocked. A pair whose record doesn't say how its
 * words were made counts as the old kind.
 */
export function oldCode(p: Pick<PeerView, "status" | "code_version">): boolean {
  return p.status === "paired" && codeVersion(p.code_version) < 2;
}

/** What a connection that needs a check means, in the Devices dialog. */
export function unverifiedText(): string {
  return "No cards go between you and your friend until you check six words again and they are the same. Do it with your friend next to you or on a call. If you can't, remove your friend's agent here and ask your friend for a new link.";
}

// ---------- a re-check ----------

/** The friend's check box at the compare step: the owner's words, so both read the same (C49 part 5, Dee). */
export const CHECK_COMPARE_LEAD = "Checking your friend. Read these six words to each other. Are they the same?";
/** The line under it. No minutes: the ending says when nobody answered in time. */
export const CHECK_COMPARE_HELP = "All six, in the same order.";
/** Its buttons. "Yes, the same" opens the system's confirming box, whose yes is "Yes, the same" too. */
export const CHECK_SAME = "Yes, the same";
export const CHECK_DIFFERENT = "No, different";

type Done = Extract<ReverifyView, { stage: "done" }>;

/** A re-check that is still going on (anything but its outcome). */
export function running(v: ReverifyView | null | undefined): boolean {
  return v != null && v.stage !== "done";
}

/** How a re-check's outcome reads: good, to be careful about, a problem to act on, or none of these. */
export type OutcomeTone = "success" | "caution" | "danger" | "neutral";

export interface Outcome {
  tone: OutcomeTone;
  /** What happened. */
  text: string;
  /** What it means for the pair, when this computer now holds it as not verified. */
  flagged: string | null;
  /** Starting another re-check now makes sense. */
  retry: boolean;
}

// The re-checks whose six words this window drew on screen, by device and
// session. The mark says only that: the words were rendered here. It does
// not say that anyone compared them, or that an answer was given or sent.
// "Verified" is only ever said of one of these: an outcome is this
// computer's own match only if its user had words to compare.
const WORDS_RENDERED_MAX = 64;
const rendered = new Set<string>();
const renderedKey = (v: Pick<ReverifyView, "device_id" | "session">) => JSON.stringify([v.device_id, v.session]);

/** This window is drawing the words of this re-check for its user. */
export function markWordsRendered(v: Pick<ReverifyView, "device_id" | "session">): void {
  const key = renderedKey(v);
  rendered.delete(key);
  rendered.add(key);
  // The oldest go first: only the latest re-checks can still end.
  for (const old of rendered) {
    if (rendered.size <= WORDS_RENDERED_MAX) break;
    rendered.delete(old);
  }
}

/** Whether this window drew the words of this re-check. Nothing about what was answered. */
export function wereWordsRendered(v: Pick<ReverifyView, "device_id" | "session">): boolean {
  return rendered.has(renderedKey(v));
}

/** Forget which words were rendered (for tests: a new window starts with none). */
export function forgetWordsRendered(): void {
  rendered.clear();
}

/**
 * The other device said its own check failed. The backend leaves the key
 * out when it didn't, so anything there counts, an empty text too: what
 * the text says is never read.
 */
export function peerWarned(v: Pick<ReverifyView, "peer_warning">): boolean {
  return v.peer_warning !== undefined;
}

/**
 * Whether this computer's record of the pair is as it was before this
 * re-check. It is while the re-check runs, and after anything the other
 * device ended. This computer's own outcome changes it when it is a match
 * (the pair is recorded as verified) or flags the pair.
 */
export function recordUnchanged(v: ReverifyStage): boolean {
  if (v.stage !== "done") return true;
  return v.by_peer || (!v.flagged && v.outcome !== "match");
}

const FAILED_THERE = "Your friend's side says the check failed there.";

/**
 * What a check that marked the other side unchecked means, in the box of a
 * friend who uses the Batonly app (C49, Dee, 15 Dec). Only the no-name form
 * (part 5): a name the other device sent is never the owner's first name.
 * The owner's own box says the paused line instead, never both.
 */
export function noCardsLine(): string {
  return "No cards go between you and your friend until a six-word check passes.";
}

/**
 * The outcome of a check in this app's words, by its code and by who ended
 * it. An outcome this build doesn't know reads as "not confirmed" (the set
 * is open); the backend's own sentence is never shown, as it carries the
 * other device's name. No sentence carries a name (C49 part 5).
 *
 * `wordsRendered`: this window drew this check's words for its user
 * (`wereWordsRendered`); it says nothing about an answer. A match reads as
 * checked only when this computer's user gave it (`by_peer` false) on words
 * they were shown, and the other device reported no failure of its own
 * (`peerWarned`); any other match says what happened and offers another
 * check, never "checked" (audit CR-01).
 *
 * "Nothing was changed" or "Nothing was confirmed" is said only where this
 * computer's record is as it was: a check this computer ended as a failure
 * (`bad_commitment`, `incomplete`) always flags the connection, and says so.
 */
export function outcome(
  v: Pick<Done, "outcome" | "by_peer" | "flagged"> & Pick<ReverifyView, "peer_warning">,
  wordsRendered: boolean = false,
): Outcome {
  const flagged = v.flagged ? noCardsLine() : null;
  const say = (text: string, tone: OutcomeTone = "neutral", retry = true): Outcome => ({ tone, text, flagged, retry });
  switch (v.outcome) {
    case "match":
      if (v.by_peer) {
        return say(
          "Your friend said the six words were the same, but you haven't answered on this computer. Check again to confirm it here.",
        );
      }
      if (!wordsRendered) {
        return say(
          "A check with your friend ended with the words the same, but this window didn't show you the words. Check again to confirm it here.",
        );
      }
      if (peerWarned(v)) {
        return say(
          "You said the six words were the same, but your friend's side did not confirm it. Don't rely on this until you have checked again together.",
          "caution",
        );
      }
      return say("Your friend is checked. You said the six words were the same.", "success", false);
    case "mismatch":
      return v.by_peer
        ? say(
            "Your friend said the six words were different. Nothing was changed on this computer. Check again before you rely on it.",
            "danger",
          )
        : say("You said the six words were different.", "danger");
    case "declined":
      return v.by_peer
        ? say("Your friend didn't accept the check. Nothing was changed.")
        : say("You declined the check. Your friend's side was told.", "neutral", false);
    case "cancelled":
      return v.by_peer ? say("Your friend cancelled the check.") : say("You cancelled the check.");
    case "timeout":
      return say("Neither of you answered in time. Nothing was confirmed.");
    case "bad_commitment":
      return v.by_peer
        ? say(FAILED_THERE, "danger")
        : say(
            "The check failed, so no six words were shown. Your friend is no longer checked on this computer.",
            "danger",
          );
    case "incomplete":
      return v.by_peer
        ? say(FAILED_THERE, "danger")
        : say("The check was cut off before it finished. Your friend is no longer checked on this computer.", "danger");
    case "busy":
      return say("A check with your friend is already open. Finish that one first.", "neutral", false);
    case "rate_limited":
      return say(
        `Your friend's side takes at most ${REQUESTS_PER_DAY} check requests a day from this computer, and today's are used. Try again tomorrow.`,
        "neutral",
        false,
      );
    case "stale_key":
      return say("The check couldn't be done just now. Nothing was changed.");
    case "unsupported":
      return say("Your friend needs to update Batonly before you can check six words.", "neutral", false);
    default:
      // out_of_order, other, and any outcome this build doesn't know. "Nothing was changed" only if nothing was flagged.
      return say(
        v.flagged
          ? "The check ended, and the six words were not confirmed."
          : "The check ended, and the six words were not confirmed. Nothing was changed.",
      );
  }
}

/**
 * The warning shown when the other device said its own check failed. That
 * report never changes this computer's record, but the check's own outcome
 * may have: "Nothing was changed" is said only when `unchanged` is true
 * (`recordUnchanged`).
 */
export function peerWarningText(unchanged: boolean = false): string {
  const record = unchanged ? " Nothing was changed on this computer." : "";
  return `${FAILED_THERE}${record} If you didn't expect that, check again.`;
}

/**
 * One line for a check that isn't open in its dialog, and the label of the
 * button that opens it. `wordsRendered` as for `outcome`.
 */
export function reverifyBanner(
  v: ReverifyView,
  wordsRendered: boolean = false,
): { text: string; action: string; urgent: boolean } {
  const line = bannerLine(v, wordsRendered);
  // The other device says its check failed: the banner adds that, urgently, at any stage and after any outcome.
  return peerWarned(v) ? { ...line, text: `${line.text} ${peerWarningText(recordUnchanged(v))}`, urgent: true } : line;
}

function bannerLine(v: ReverifyView, wordsRendered: boolean): { text: string; action: string; urgent: boolean } {
  switch (v.stage) {
    case "prompt":
      return { text: "Your friend asks to check six words with you.", action: "Answer", urgent: true };
    case "compare":
      return { text: "The six words with your friend are ready.", action: "Compare", urgent: true };
    case "done": {
      const o = outcome(v, wordsRendered);
      // A match that isn't this computer's own: the way on is another check, which its dialog offers.
      const unverified = v.outcome === "match" && o.tone !== "success";
      return {
        text: unverified ? o.text : `Check with your friend: ${o.text}`,
        action: unverified ? "Check again" : "Details",
        urgent: o.tone === "danger" || o.tone === "caution" || v.flagged,
      };
    }
    default:
      return { text: "A six-word check with your friend is waiting.", action: "Open…", urgent: false };
  }
}

/** A check command failed in a way that has no code: the backend's own sentence is never shown. */
export const REVERIFY_FAILED = "That didn't go through. Try again.";
/** Asking for a check (start, or a changed key's check) failed. */
export const REVERIFY_START_FAILED = "The check couldn't start. Try again.";
/** "Yes, the same" in the check box after the check had already ended (code `check_ended`; Dee). */
export const CHECK_ENDED_TEXT = "This check had already ended, so your answer didn't count. Nothing was changed.";

/** The same in the pairing window, for the one who opened the link (`join`) and the one who made it (`show`). */
export function pairEndedText(role: "show" | "join"): string {
  return role === "show"
    ? "This had already ended, so your answer didn't count. Nothing was changed. Copy a new invite link."
    : "This had already ended, so your answer didn't count. Nothing was changed. Ask your friend for a new link.";
}

/** A refusal with a code this build has no words for: the code goes only in "Copy details" (`reverifyErrorCode`). */
export const REVERIFY_WENT_WRONG = "Something went wrong.";

/**
 * Why a check command was refused, in this app's words. Cancel and dismiss
 * reject with a code (an `IpcError`: `reverify_session_mismatch`,
 * `reverify_not_running`, `reverify_running`, `internal`). Respond and
 * decide still reject with the backend's sentence: that, and anything else
 * without a code, reads as `REVERIFY_FAILED`, never echoed. A code this
 * build doesn't know reads as `REVERIFY_WENT_WRONG`, never in the sentence.
 */
export function reverifyErrorText(e: unknown): string {
  const err = asIpcError(e);
  switch (err.code) {
    case "reverify_session_mismatch":
      return "That check was replaced by a newer one. Nothing was changed.";
    case "reverify_not_running":
      return "That check has already ended. Nothing was cancelled.";
    case "reverify_running":
      return "That check is still running. Cancel it first.";
    case "not_confirmed":
    case "confirm_too_fast":
    case "dialog_open":
    case "confirm_wait":
    case "confirm_timed_out":
      return sixWordsRefusal(err.code) ?? NOT_CONFIRMED;
    case "check_ended":
      // "Yes, the same" after the words left the screen: no box was shown (Dee).
      return CHECK_ENDED_TEXT;
    case "internal":
      return "Batonly ran into a problem of its own. Try again.";
    case "unknown":
      return REVERIFY_FAILED;
    default:
      return REVERIFY_WENT_WRONG;
  }
}

/** The code "Copy details" carries, for a refusal that reads as `REVERIFY_WENT_WRONG`; null for any other. */
export function reverifyErrorCode(e: unknown): string | null {
  return reverifyErrorText(e) === REVERIFY_WENT_WRONG ? asIpcError(e).code : null;
}

// ---------- tasks ----------

/** A's own hold on a task: its model key waits until the safety words are re-checked. */
export function heldForReverify(t: Pick<TaskView, "waiting_on" | "status">): boolean {
  return t.waiting_on === "reverify" && !isFinished(t.status);
}

/**
 * The other computer holds this pair as not verified, and for that reason
 * refused the task (not accepted) or ended it (cancelled, after words that
 * didn't match).
 */
export function refusedUnverified(t: Pick<TaskView, "reason" | "status">): boolean {
  // The OTHER computer flagged the pair: this computer's own record (and its agent's `unverified`) can't say
  // whether that is resolved, so the hint and its re-check stay whenever this was the reason.
  return t.reason === "peer_unverified" && (t.status === "not_accepted" || t.status === "canceled");
}

/** Waiting for a check (Mode 2: the card pays with a key from this computer). No name (C49 part 5). */
export function heldText(): string {
  return "Waiting: check six words with your friend. This card pays for its AI with a key from this computer, and the key goes only to someone you have checked.";
}

export function refusedUnverifiedText(): string {
  return "Your friend needs a six-word check with you first. Start one with your friend next to you or on a call, then pass the card again.";
}
