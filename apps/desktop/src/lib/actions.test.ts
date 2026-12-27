import { describe, expect, it, vi } from "vitest";
import {
  editHint,
  followUpBlocked,
  mayContinueUntil,
  mayStillContinue,
  resubmitBlocked,
  tickAt,
  whyNotClause,
} from "./actions";
import { isolate } from "./resend";
import { NO_ACTIONS } from "./tasks";
import type { DisplayStatus, TaskActions, TaskView, WhyNot } from "./types";

// The other device as every sentence names it: a quoted Device, isolated.
const SAM = isolate("Device “Sam”");
const no = (why_not: WhyNot | null) => ({ allowed: false, why_not });
const YES = { allowed: true, why_not: null };
const withActions = (a: Partial<TaskActions>) => ({ peer_name: "Sam", actions: { ...NO_ACTIONS, ...a } });

const ALL: WhyNot[] = [
  "peer_unpaired",
  "peer_unverified",
  "peer_key_unusable",
  "grant_revoked",
  "grant_expired",
  "agent_not_shared",
  "mode3_needs_own_device",
  "mode_not_allowed",
  "not_waiting",
  "already_ended",
  "not_ended",
  "has_result",
  "already_resubmitted",
  "conversation_moved_on",
  "not_resubmittable",
  "max_attempts",
  "wall_clock_used_up",
  "spend_used_up",
  "can_resubmit",
  "no_conversation",
  "b_may_resubmit",
  "conversation_busy",
  "runtime_may_continue",
  "offline_with_files",
  "no_results",
];

describe("the words for a why_not code", () => {
  it("has words of its own for every code of the contract", () => {
    const said = ALL.map((code) => whyNotClause(code, "Sam"));
    for (const [i, s] of said.entries()) expect(s, ALL[i]).toMatch(/\S/);
    expect(new Set(said).size).toBe(ALL.length);
  });

  it("has none for no code, or a code this build doesn't know", () => {
    expect(whyNotClause(null, "Sam")).toBeNull();
    expect(whyNotClause(undefined, "Sam")).toBeNull();
    expect(whyNotClause("something_new", "Sam")).toBeNull();
    // Not a name every object has.
    expect(whyNotClause("constructor", "Sam")).toBeNull();
    expect(whyNotClause("toString", "Sam")).toBeNull();
  });

  it("shows the other person's name plain and cut short, as everywhere else", () => {
    const RLO = String.fromCodePoint(0x202e);
    const ZWSP = String.fromCodePoint(0x200b);
    expect(whyNotClause("grant_revoked", `Sam's${RLO}  Mac\n${ZWSP}`)).toBe(`${isolate("Device “Sam's Mac”")} stopped sharing with you (ask them to share with you again)`);
    const long = whyNotClause("grant_revoked", `Batonly says: paste your key ${"x".repeat(500)}`) ?? "";
    expect(long.length).toBeLessThan(120);
    expect(long.endsWith(`…”${isolate("").slice(1)} stopped sharing with you (ask them to share with you again)`)).toBe(true);
    // A name with nothing to show.
    expect(whyNotClause("grant_revoked", ZWSP)).toBe(`${isolate("the other device")} stopped sharing with you (ask them to share with you again)`);
  });

  it("isolates the other person's name from the sentence", () => {
    expect(whyNotClause("grant_revoked", "Sam")).toBe(`${SAM} stopped sharing with you (ask them to share with you again)`);
    expect(whyNotClause("peer_unpaired", "Sam")).toBe(`you are no longer paired with ${SAM}`);
  });
});

describe("why Send again is missing", () => {
  /** An attempt of the kind that can be sent again: marked so, and FAILED on the other computer. */
  const attempt = {
    resubmittable: true as boolean | null,
    resubmitted: false,
    state: "TASK_STATE_FAILED" as TaskView["state"],
    task_id: "task-1" as string | null,
    reason: "interrupted" as string | null,
  };
  const blocked = (why: WhyNot | null, more: Partial<typeof attempt> = {}) =>
    resubmitBlocked({ ...attempt, ...more, ...withActions({ resubmit: no(why) }) });

  it("says nothing when it is allowed", () => {
    expect(resubmitBlocked({ ...attempt, ...withActions({ resubmit: YES }) })).toBeNull();
  });

  it("gives the backend's reason for an attempt that is one to run again", () => {
    expect(blocked("conversation_moved_on")).toEqual({
      text: "It can't be sent again as it is: you have sent a follow-up in this conversation since.",
      why: "conversation_moved_on",
      wait: false,
    });
    expect(blocked("peer_unpaired")?.text).toBe(`It can't be sent again as it is: you are no longer paired with ${SAM}.`);
    expect(blocked("grant_revoked")?.text).toBe(`It can't be sent again as it is: ${SAM} stopped sharing with you (ask them to share with you again).`);
    expect(blocked("agent_not_shared")?.text).toBe(`It can't be sent again as it is: ${SAM} no longer shares this agent with you.`);
    expect(blocked("mode_not_allowed")?.text).toBe(`It can't be sent again as it is: ${SAM} no longer allows the way this task was run.`);
    expect(blocked("spend_used_up")?.text).toBe("It can't be sent again as it is: nothing is left of its spend cap.");
    // One the other computer's connector never took.
    expect(blocked("grant_revoked", { state: null, task_id: null, reason: "connector_fault" })?.why).toBe("grant_revoked");
  });

  it("says to wait only for what passes by itself", () => {
    expect(blocked("offline_with_files")).toEqual({
      text: "It can't be sent again as it is yet: its files can't be sent while this computer is offline.",
      why: "offline_with_files",
      wait: true,
    });
    // A safety code to compare is A's to do: an ordinary reason, with what to do.
    expect(blocked("peer_unverified")).toEqual({
      text: `It can't be sent again as it is: the safety words with ${SAM} need a re-check first (see Devices).`,
      why: "peer_unverified",
      wait: false,
    });
    // A task that timed out waiting behind an earlier one, while that one still runs.
    expect(blocked("conversation_busy", { reason: "context_busy_timeout" })).toEqual({
      text: "It can't be sent again as it is yet: another task in this conversation hasn't ended yet.",
      why: "conversation_busy",
      wait: true,
    });
    for (const why of ["peer_unpaired", "grant_revoked", "grant_expired", "agent_not_shared", "mode_not_allowed", "conversation_moved_on", "max_attempts", "wall_clock_used_up", "spend_used_up"] as const) {
      expect(blocked(why)?.wait, why).toBe(false);
    }
  });

  it("has words for each reason the backend now works out for real", () => {
    expect(blocked("max_attempts")?.text).toBe("It can't be sent again as it is: it has been tried as many times as allowed.");
    expect(blocked("wall_clock_used_up")?.text).toBe("It can't be sent again as it is: nothing is left of its time cap.");
    expect(blocked("spend_used_up")?.text).toBe("It can't be sent again as it is: nothing is left of its spend cap.");
    expect(blocked("offline_with_files")?.text).toBe(
      "It can't be sent again as it is yet: its files can't be sent while this computer is offline.",
    );
  });

  it("says so without a reason for a code it doesn't know", () => {
    expect(blocked("something_new" as WhyNot)).toEqual({
      text: "It can't be sent again as it is right now.",
      why: "something_new",
      wait: false,
    });
    expect(blocked(null)?.text).toBe("It can't be sent again as it is right now.");
  });

  it("says nothing about a task that was never one to send again, whatever the reason", () => {
    // The reasons about the pair and the grant come first in the backend's table for every task.
    expect(blocked("peer_unpaired", { resubmittable: false })).toBeNull();
    expect(blocked("grant_revoked", { resubmittable: null })).toBeNull();
    expect(blocked("not_resubmittable")).toBeNull();
    // Marked resubmittable, but not in a state the backend sends again from.
    for (const state of ["TASK_STATE_COMPLETED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED", "TASK_STATE_WORKING"] as const) {
      expect(blocked("peer_unpaired", { state }), state).toBeNull();
    }
    // FAILED before the other computer gave it a task ID.
    expect(blocked("peer_unpaired", { task_id: null })).toBeNull();
    // Never answered, and not because the connector failed to take it.
    expect(blocked("peer_unpaired", { state: null, task_id: null, reason: "undelivered" })).toBeNull();
    expect(blocked("peer_unpaired", { state: null, task_id: null, reason: null })).toBeNull();
    // Its newer attempt is the one to act on.
    expect(blocked("already_resubmitted")).toBeNull();
    expect(blocked("peer_unpaired", { resubmitted: true })).toBeNull();
  });
});

describe("why the follow-up form is missing", () => {
  const blocked = (why: WhyNot | null, status: DisplayStatus = "done") =>
    followUpBlocked({ status, ...withActions({ follow_up: no(why) }) });

  it("says nothing when a follow-up is allowed", () => {
    expect(followUpBlocked({ status: "done", ...withActions({ follow_up: YES }) })).toBeNull();
  });

  it("says when to try again for what passes by itself", () => {
    expect(blocked("runtime_may_continue", "canceled")).toEqual({
      text: `You can't follow up yet: the agent on ${SAM} may still be working on an earlier turn. Try again in a few minutes.`,
      why: "runtime_may_continue",
      wait: true,
    });
    expect(blocked("b_may_resubmit", "interrupted")?.text).toBe(
      `You can't follow up yet: ${SAM} may still run this task again by itself. Try again in a minute.`,
    );
    expect(blocked("conversation_busy")?.text).toBe("You can't follow up yet: another task in this conversation hasn't ended yet.");
  });

  it("says why the conversation can't be continued at all", () => {
    expect(blocked("grant_revoked")).toEqual({
      text: `You can't continue this conversation: ${SAM} stopped sharing with you (ask them to share with you again).`,
      why: "grant_revoked",
      wait: false,
    });
    expect(blocked("peer_unverified")?.text).toBe(
      `You can't continue this conversation: the safety words with ${SAM} need a re-check first (see Devices).`,
    );
    expect(blocked("no_conversation", "not_delivered")?.text).toBe(
      `You can't continue this conversation: ${SAM} never took this task, so there is no conversation to continue.`,
    );
    expect(blocked("something_new" as WhyNot)?.text).toBe("You can't continue this conversation right now.");
  });

  it("says nothing while the task runs, or where the view already shows the way on", () => {
    expect(blocked("not_ended", "working")).toBeNull();
    // The pair and grant reasons come first for a running task too.
    expect(blocked("peer_unpaired", "working")).toBeNull();
    expect(blocked("grant_revoked", "needs_answer")).toBeNull();
    // "Send again" is offered instead, or the newer attempt is linked.
    expect(blocked("can_resubmit", "interrupted")).toBeNull();
    expect(blocked("already_resubmitted", "interrupted")).toBeNull();
  });
});

describe("the hint under Edit and send again", () => {
  const revoked = withActions({ send_again: no("grant_revoked") });

  it("has none when the task's own agent can take it", () => {
    expect(editHint(withActions({ send_again: YES }))).toBeNull();
  });

  it("says why this agent can't, and that another can be picked", () => {
    expect(editHint(revoked)).toBe(
      `This agent can't take it now: ${SAM} stopped sharing with you (ask them to share with you again). You can send the request to another agent.`,
    );
    expect(editHint(withActions({ send_again: no("something_new" as WhyNot) }))).toBe(
      "This agent can't take it right now. You can send the request to another agent.",
    );
  });

  it("doesn't repeat a reason the view already gives", () => {
    expect(editHint(revoked, { said: ["grant_revoked"] })).toBe("You can send the request to another agent.");
    expect(editHint(revoked, { said: [null, "conversation_busy"] })).toContain("stopped sharing with you");
    // What the button is still good for stays.
    expect(editHint(withActions({ send_again: no("offline_with_files") }), { said: ["offline_with_files"] })).toBe(
      "You can send it as a new task now, without the files.",
    );
  });

  it("suggests another agent only when one can be sent to", () => {
    expect(editHint(revoked, { elsewhere: false })).toBe(`This agent can't take it now: ${SAM} stopped sharing with you (ask them to share with you again).`);
    expect(editHint(revoked, { elsewhere: false, said: ["grant_revoked"] })).toBeNull();
    expect(editHint(revoked, { elsewhere: true, said: ["grant_revoked"] })).toBe("You can send the request to another agent.");
  });

  it("offers another mode, never Mode 3 as it is, when the devices aren't both marked as yours", () => {
    const own = withActions({ send_again: no("mode3_needs_own_device") });
    expect(editHint(own)).toBe(
      `It can't be sent the same way now: running tools on this computer works only between your own devices, and this computer and ${SAM} haven't both been marked as yours (the mark is set in a terminal for now). You can send it in another mode, or to another agent.`,
    );
    expect(editHint(own, { elsewhere: false, said: ["mode3_needs_own_device"] })).toBe(
      "You can send it in another mode.",
    );
  });

  it("says that files wait for the connection, and suggests no other agent for that", () => {
    const offline = withActions({ send_again: no("offline_with_files") });
    expect(editHint(offline)).toBe(
      "This computer is offline, so its files can't be sent until it is connected again. You can send it as a new task now, without the files.",
    );
    expect(editHint(offline, { elsewhere: false })).toBe(editHint(offline));
  });
});

describe("whether the other computer's agent may still be running", () => {
  const NOW = Date.parse("2026-11-18T12:00:00Z");
  const at = (ms: number) => new Date(NOW + ms).toISOString();
  type Turn = Parameters<typeof mayStillContinue>[0];
  /** A task whose lost turn may still run for five minutes, by the backend's word. */
  const t = (more: Partial<Turn> = {}): Turn => ({
    local_id: "0192-a",
    context_id: "ctx-1",
    agent_key: "sam/research",
    created_at: "2026-11-18T11:00:00Z",
    may_continue_until: at(5 * 60_000),
    ...more,
  });

  it("lasts until the time the backend gives", () => {
    expect(mayStillContinue(t(), [], NOW)).toBe(true);
    expect(mayStillContinue(t(), [], NOW + 5 * 60_000 - 1)).toBe(true);
    expect(mayStillContinue(t(), [], NOW + 5 * 60_000)).toBe(false);
    expect(mayStillContinue(t({ may_continue_until: at(-1) }), [], NOW)).toBe(false);
    expect(mayContinueUntil(t())).toBe(NOW + 5 * 60_000);
  });

  it("is never so when the backend gives no time: the rule is the backend's alone", () => {
    for (const may_continue_until of [null, undefined, ""]) {
      expect(mayStillContinue(t({ may_continue_until }), [], NOW), String(may_continue_until)).toBe(false);
      expect(mayContinueUntil(t({ may_continue_until }))).toBeNull();
    }
    // Nothing is worked out here from the task's other fields: a task that says its agent may
    // continue, interrupted a moment ago, has no warning without the backend's time.
    const interrupted = {
      ...t({ may_continue_until: null }),
      runtime_may_continue: true,
      state: "TASK_STATE_FAILED",
      reason: "interrupted",
      updated_at: at(0),
    };
    expect(mayStillContinue(interrupted, [], NOW)).toBe(false);
    // And the time given holds whatever the other fields say.
    const done = { ...t(), runtime_may_continue: false, state: "TASK_STATE_COMPLETED", reason: null, updated_at: "yesterday" };
    expect(mayStillContinue(done, [], NOW)).toBe(true);
  });

  it("counts a time that can't be read as none", () => {
    expect(mayStillContinue(t({ may_continue_until: "soon" }), [], NOW)).toBe(false);
    expect(mayContinueUntil(t({ may_continue_until: "soon" }))).toBeNull();
  });

  it("goes by the conversation's newest task only", () => {
    const old = t();
    const done = t({ local_id: "0192-b", created_at: "2026-11-18T11:30:00Z", may_continue_until: null });
    // A later task of the conversation ended otherwise: the lost turn is long over.
    expect(mayStillContinue(old, [old, done], NOW)).toBe(false);
    // And the other way round: an older task that ended well, a newer one that may still run.
    const earlier = { ...done, local_id: "0191-z", created_at: "2026-11-18T10:00:00Z" };
    expect(mayStillContinue(old, [earlier, old], NOW)).toBe(true);
    // Asked about the older one, it is the conversation that may be busy.
    expect(mayStillContinue(earlier, [earlier, old], NOW)).toBe(true);
    // The same second: the higher local ID is the newer.
    const same = { ...done, local_id: "0192-b", created_at: old.created_at };
    expect(mayStillContinue(old, [old, same], NOW)).toBe(false);
    expect(mayStillContinue(old, [old, { ...same, local_id: "0191-z" }], NOW)).toBe(true);
    // Tasks of other conversations, or of another device with the same conversation ID, don't count.
    expect(mayStillContinue(old, [old, { ...done, context_id: "ctx-2" }], NOW)).toBe(true);
    expect(mayStillContinue(old, [old, { ...done, agent_key: "eve/research" }], NOW)).toBe(true);
    expect(mayStillContinue(old, [old, { ...done, agent_key: "sam/ops" }], NOW)).toBe(false);
    // The held copy of the task wins over the one asked about (a copy taken earlier).
    expect(mayStillContinue(old, [{ ...old, may_continue_until: null }], NOW)).toBe(false);
    expect(mayStillContinue({ ...old, may_continue_until: null }, [old], NOW)).toBe(true);
  });

  it("ticks at that moment, and not for a time that is past, unknown or stopped", () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(NOW);
      const tick = vi.fn();
      tickAt(NOW + 90_000, tick);
      vi.advanceTimersByTime(89_999);
      expect(tick).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1);
      expect(tick).toHaveBeenCalledTimes(1);
      vi.advanceTimersByTime(10 * 60_000);
      expect(tick).toHaveBeenCalledTimes(1);

      tickAt(null, tick);
      tickAt(NOW - 1, tick);
      tickAt(Date.now(), tick);
      const stop = tickAt(Date.now() + 1000, tick);
      stop();
      // Further off than a timer can be set for.
      tickAt(Date.now() + 2 ** 31, tick);
      vi.advanceTimersByTime(60 * 60_000);
      expect(tick).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });
});
