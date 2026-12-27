// What A can do with a task comes from the backend (`TaskView.actions`,
// ui-contract.md § 2.5.8): whether an action is allowed, and a `why_not`
// code when it isn't. The words for each code are written here, never taken
// from the backend. Pure helpers, tested in actions.test.ts.

import { isFinished, quotedDevice } from "./format";
import { isolate } from "./resend";
import type { TaskView, WhyNot } from "./types";

type Blocked = Pick<TaskView, "actions" | "peer_name">;

/**
 * Each `why_not` code as the end of a sentence ("… : you are no longer
 * paired with Device “Sam”"). `who` is the other device as `quotedDevice`
 * names it, already isolated.
 */
const CLAUSE: Record<WhyNot, (who: string) => string> = {
  peer_unpaired: (who) => `you are no longer paired with ${who}`,
  peer_unverified: (who) => `the safety words with ${who} need a re-check first (see Devices)`,
  peer_key_unusable: (who) =>
    `the encryption key of ${who} can't be used, so nothing can be sent to it. Remove the pair and pair again (see Devices)`,
  grant_revoked: (who) => `${who} stopped sharing with you (ask them to share with you again)`,
  grant_expired: (who) => `what ${who} shared with you has expired (ask them to share it again)`,
  agent_not_shared: (who) => `${who} no longer shares this agent with you`,
  mode3_needs_own_device: (who) =>
    `running tools on this computer works only between your own devices, and this computer and ${who} haven't both been marked as yours (the mark is set in a terminal for now)`,
  mode_not_allowed: (who) => `${who} no longer allows the way this task was run`,
  not_waiting: () => "the task isn't waiting for your answer",
  already_ended: () => "the task has ended",
  not_ended: () => "the task hasn't ended",
  has_result: () => "the task has a result, so continue it with a follow-up instead",
  already_resubmitted: () => "it was already sent again, so use the newer attempt",
  conversation_moved_on: () => "you have sent a follow-up in this conversation since",
  not_resubmittable: (who) => `${who} didn't mark it as safe to run again`,
  max_attempts: () => "it has been tried as many times as allowed",
  wall_clock_used_up: () => "nothing is left of its time cap",
  spend_used_up: () => "nothing is left of its spend cap",
  can_resubmit: () => "this task can still be sent again as it is, which a follow-up would rule out",
  no_conversation: (who) => `${who} never took this task, so there is no conversation to continue`,
  b_may_resubmit: (who) => `${who} may still run this task again by itself. Try again in a minute`,
  conversation_busy: () => "another task in this conversation hasn't ended yet",
  runtime_may_continue: (who) => `the agent on ${who} may still be working on an earlier turn. Try again in a few minutes`,
  offline_with_files: () => "its files can't be sent while this computer is offline",
  no_results: () => "no results were saved",
};

/**
 * The words for a `why_not` code, or null for none or one this build doesn't
 * know (the set is open). The name is the other device's word: always
 * `Device “…”`, plain and cut short (`quotedDevice`), and isolated.
 */
export function whyNotClause(why: string | null | undefined, peerName: string): string | null {
  if (!why || !Object.hasOwn(CLAUSE, why)) return null;
  return CLAUSE[why as WhyNot](isolate(quotedDevice(peerName, "the other device")));
}

/** `lead`, then the reason if this build has words for the code. */
function sentence(lead: string, why: string | null, peerName: string, unknown = `${lead} right now.`): string {
  const clause = whyNotClause(why, peerName);
  return clause ? `${lead}: ${clause}.` : unknown;
}

/** A reason the UI gives for a missing action. */
export interface Blocker {
  /** The sentence shown. */
  text: string;
  /** The backend's code, to say each reason only once. */
  why: string | null;
  /** It passes by itself: the action comes back, so the view offers no other way on meanwhile. */
  wait: boolean;
}

/**
 * Reasons against "Send again" that pass by themselves: the connection
 * coming back, and another task of the conversation ending (which holds up
 * a task that timed out waiting behind it, `context_busy_timeout`). Not a
 * safety code to confirm: that is A's to do, and until then the same row
 * blocks a follow-up too.
 */
const RESUBMIT_WAITS: readonly string[] = ["offline_with_files", "conversation_busy"];

/**
 * Why "Send again" (a new attempt of the task as it is) is missing on an
 * attempt that is one to run again; null when it is allowed, when the
 * attempt already has a newer one, or when the task isn't that kind at all.
 * The backend's reasons about the pair and the grant come first whatever
 * the task is, so the kind is checked here as the backend checks it
 * (`TaskView::is_resubmittable_kind`): marked resubmittable, and FAILED on
 * the other computer or never taken by its connector.
 */
export function resubmitBlocked(
  t: Blocked & Pick<TaskView, "resubmittable" | "resubmitted" | "state" | "task_id" | "reason">,
): Blocker | null {
  const a = t.actions.resubmit;
  if (a.allowed || t.resubmittable !== true || t.resubmitted) return null;
  const kind =
    t.state === "TASK_STATE_FAILED" ? t.task_id !== null : t.state === null && t.reason === "connector_fault";
  if (!kind) return null;
  if (a.why_not === "not_resubmittable" || a.why_not === "already_resubmitted") return null;
  const wait = a.why_not !== null && RESUBMIT_WAITS.includes(a.why_not);
  const text = wait
    ? sentence("It can't be sent again as it is yet", a.why_not, t.peer_name)
    : sentence("It can't be sent again as it is", a.why_not, t.peer_name);
  return { text, why: a.why_not, wait };
}

/**
 * Why the follow-up form is missing on an ended task; null when a follow-up
 * is allowed, the task hasn't ended, or the way on is the task's own
 * "Send again" or its newer attempt (which the view already says).
 */
export function followUpBlocked(t: Blocked & Pick<TaskView, "status">): Blocker | null {
  const a = t.actions.follow_up;
  if (a.allowed || !isFinished(t.status)) return null;
  if (a.why_not === "not_ended" || a.why_not === "can_resubmit" || a.why_not === "already_resubmitted") return null;
  const wait =
    a.why_not === "b_may_resubmit" || a.why_not === "conversation_busy" || a.why_not === "runtime_may_continue";
  const text = sentence(wait ? "You can't follow up yet" : "You can't continue this conversation", a.why_not, t.peer_name);
  return { text, why: a.why_not, wait };
}

/**
 * For "Edit and send again", `why_not` is a hint, not a reason to hide the
 * button: the Send dialog lets A pick another agent, or send without the
 * files. Null when the task's own agent can take it as it is, or there is
 * nothing left to say: `said` are the reasons the view already gives (each
 * is stated once), and another agent is suggested only when `elsewhere`
 * says one can be sent to.
 */
export function editHint(t: Blocked, options: { said?: (string | null)[]; elsewhere?: boolean } = {}): string | null {
  const a = t.actions.send_again;
  if (a.allowed) return null;
  const said = a.why_not !== null && (options.said ?? []).includes(a.why_not);
  const parts: string[] = [];
  if (a.why_not === "offline_with_files") {
    if (!said) parts.push("This computer is offline, so its files can't be sent until it is connected again.");
    // What the button is still good for, said even when the reason was given above.
    parts.push("You can send it as a new task now, without the files.");
    return parts.join(" ");
  }
  if (a.why_not === "mode3_needs_own_device") {
    // Never as it is (Mode 3): the Send dialog asks for another mode.
    if (!said) parts.push(sentence("It can't be sent the same way now", a.why_not, t.peer_name));
    parts.push(
      options.elsewhere ?? true
        ? "You can send it in another mode, or to another agent."
        : "You can send it in another mode.",
    );
    return parts.join(" ");
  }
  if (!said) parts.push(sentence("This agent can't take it now", a.why_not, t.peer_name, "This agent can't take it right now."));
  if (options.elsewhere ?? true) parts.push("You can send the request to another agent.");
  return parts.length > 0 ? parts.join(" ") : null;
}

type Conversing = Pick<TaskView, "local_id" | "context_id" | "agent_key" | "created_at" | "may_continue_until">;

const device = (agentKey: string) => agentKey.split("/")[0];

/**
 * Whether B's agent may still be running a turn in `t`'s conversation that
 * it couldn't stop (#173), so that a new task or attempt would very likely
 * do the work twice: until `mayContinueUntil`.
 */
export function mayStillContinue(t: Conversing, tasks: Conversing[] = [], now: number = Date.now()): boolean {
  const until = mayContinueUntil(t, tasks);
  return until !== null && now < until;
}

/**
 * Until when (ms since the epoch) `mayStillContinue` holds for `t`, so the
 * view can drop its warnings at that moment; null when it doesn't hold at
 * any time. The backend's word alone: `may_continue_until` (ui-contract.md
 * § 2.5.1), which it sets only on a task whose lost turn could go on, and
 * leaves null otherwise. As the backend applies it for a follow-up, the
 * conversation's newest task (among `tasks`, and `t` itself) is the one
 * that counts: a later task that ended otherwise means the turn is over.
 * A time that can't be read is no time.
 */
export function mayContinueUntil(t: Conversing, tasks: Conversing[] = []): number | null {
  // The held copy of `t` is the one to go by: `t` may be a copy taken earlier.
  let newest = tasks.find((o) => o.local_id === t.local_id) ?? t;
  for (const o of tasks) {
    if (o.context_id !== t.context_id || device(o.agent_key) !== device(t.agent_key)) continue;
    if (o.created_at > newest.created_at || (o.created_at === newest.created_at && o.local_id > newest.local_id)) {
      newest = o;
    }
  }
  if (!newest.may_continue_until) return null;
  const until = Date.parse(newest.may_continue_until);
  return Number.isNaN(until) ? null : until;
}

/**
 * Call `tick` when `until` is reached, for a clock that otherwise ticks
 * only now and then. Returns what stops it; nothing is scheduled for a
 * time that is null or has passed.
 */
export function tickAt(until: number | null, tick: () => void): () => void {
  if (until === null) return () => {};
  const wait = until - Date.now();
  // Past, or further off than a timer can be set for: the regular tick does.
  if (wait <= 0 || wait > 2 ** 31 - 1) return () => {};
  const timer = setTimeout(tick, wait);
  return () => clearTimeout(timer);
}
