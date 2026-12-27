import { describe, expect, it } from "vitest";
import {
  canEditAndResend,
  capHit,
  clampLimits,
  clearDraft,
  DRAFT_TTL_MS,
  fieldSeconds,
  followUpPay,
  initialMode,
  isolate,
  limitsProblem,
  limitsToCaps,
  loadDraft,
  NO_MODE,
  clearDraftsOfDevices,
  pruneDrafts,
  resendAgent,
  resendBasis,
  resendChoices,
  restoreFailedNote,
  sameLimits,
  saveDraft,
  shownMinutes,
  suggestLimits,
  unpairedDevices,
  usdDouble,
  usdMin,
  youPay,
  type Draft,
  type DraftStorage,
  type LimitFields,
} from "./resend";
import { NO_ACTIONS } from "./tasks";
import { actionsAlone } from "./test-actions";
import type { AgentSummary, Caps, DisplayStatus, PeerView, TaskView, WhyNot } from "./types";

type Ended = Pick<TaskView, "caps" | "b_caps" | "reason" | "usage" | "peer_name">;

const usage = (more: Partial<NonNullable<TaskView["usage"]>>) =>
  ({ seq: 2, is_final: true, wall_clock_s: 0, turns: 0, cost_source: "proxy", ...more }) as NonNullable<TaskView["usage"]>;

/** An ended task. One a cap stopped reports, unless told otherwise, that it used the whole cap. */
const ended = (caps: Caps, reason: string | null, more: Partial<Ended> = {}): Ended => ({
  caps,
  b_caps: null,
  reason,
  usage:
    reason === "cap_spend" && caps.spend_usd
      ? usage({ cost_usd: caps.spend_usd })
      : reason === "cap_wall_clock" && caps.wall_clock_s
        ? usage({ wall_clock_s: caps.wall_clock_s })
        : reason === "cap_turns" && caps.turns
          ? usage({ turns: caps.turns })
          : null,
  peer_name: "Sam",
  ...more,
});

/** A's own figure for what the task cost: what an offer of a higher spend cap needs. */
const paid = (ownSpendUsd: string) => ({ ownSpendUsd });

const fields = (spend: string, minutes: number | null, turns: number | null, seconds: number | null = null): LimitFields => ({
  spend,
  minutes,
  seconds,
  turns,
});

const GRANT: Caps = { spend_usd: "2.00", wall_clock_s: 14_400, turns: 400 };
// The other person's name, as the notes carry it: isolated from the sentence.
// The other device as every note names it: a quoted Device, isolated.
const SAM = isolate("Device “Sam”");

describe("which ended tasks offer Edit and send again", () => {
  const ALL: DisplayStatus[] = [
    "sending",
    "waiting_for_b",
    "delivered",
    "not_delivered",
    "queued_at_b",
    "waiting_for_approval",
    "working",
    "needs_answer",
    "done",
    "failed",
    "interrupted",
    "stopped_at_limit",
    "canceled",
    "declined_by_b",
    "not_accepted",
  ];
  const ENDED_WITHOUT_RESULT = [
    "not_delivered",
    "failed",
    "interrupted",
    "stopped_at_limit",
    "canceled",
    "declined_by_b",
    "not_accepted",
  ];
  const sendAgain = (why_not: WhyNot | null, status: DisplayStatus = "failed", resubmitted = false) => ({
    status,
    resubmitted,
    actions: { ...NO_ACTIONS, send_again: { allowed: why_not === null, why_not } },
  });

  it("offers it whenever the backend allows it", () => {
    expect(canEditAndResend(sendAgain(null))).toBe(true);
    expect(canEditAndResend(sendAgain(null, "canceled"))).toBe(true);
  });

  it("doesn't offer it when the backend says the task isn't one to send again", () => {
    for (const why of ["not_ended", "has_result", "already_resubmitted"] as const) {
      for (const status of ALL) expect(canEditAndResend(sendAgain(why, status)), `${why} ${status}`).toBe(false);
    }
  });

  it("still offers it when only the task's own agent can't take it: A can pick another", () => {
    const hints: WhyNot[] = [
      "peer_unpaired",
      "peer_unverified",
      "peer_key_unusable",
      "grant_revoked",
      "grant_expired",
      "agent_not_shared",
      "mode3_needs_own_device",
      "offline_with_files",
    ];
    for (const why of hints) {
      // Those reasons come first in the backend's table whatever the task is:
      // only an outcome A can act on offers it.
      expect(ALL.filter((status) => canEditAndResend(sendAgain(why, status))), why).toEqual(ENDED_WITHOUT_RESULT);
      expect(canEditAndResend(sendAgain(why, "interrupted", true)), why).toBe(false);
    }
  });

  it("doesn't offer it for a reason it doesn't know, or none at all", () => {
    // Only the known reasons about the agent and the connection are ones the Send dialog gets A past.
    const others: (WhyNot | null)[] = [
      "something_new" as WhyNot,
      "not_waiting",
      "conversation_busy",
      "no_results",
      "constructor" as WhyNot,
    ];
    for (const why of others) {
      for (const status of ALL) {
        const t = sendAgain(why, status);
        expect(canEditAndResend(t), `${why} ${status}`).toBe(false);
      }
    }
    // Not allowed, and no reason given (a view that says nothing about its actions).
    for (const status of ALL) expect(canEditAndResend({ status, resubmitted: false, actions: NO_ACTIONS }), status).toBe(false);
  });

  it("agrees with the backend's own rule for a task taken alone", () => {
    const alone = (status: DisplayStatus, resubmitted = false) => {
      const t = {
        status,
        resubmitted,
        state: (status === "done" ? "TASK_STATE_COMPLETED" : null) as TaskView["state"],
        reason: null,
        delivery: "acked" as const,
        task_id: null,
        resubmittable: null,
        results_dir: null,
      };
      return { ...t, actions: actionsAlone(t) };
    };
    expect(ALL.filter((status) => canEditAndResend(alone(status)))).toEqual(ENDED_WITHOUT_RESULT);
    expect(canEditAndResend(alone("interrupted", true))).toBe(false);
  });
});

describe("the cap that ended a task", () => {
  it("comes from the reason, else from the final usage record", () => {
    expect(capHit({ reason: "cap_spend", usage: null })).toBe("spend");
    expect(capHit({ reason: "cap_wall_clock", usage: null })).toBe("time");
    expect(capHit({ reason: "cap_turns", usage: null })).toBe("turns");
    const u = usage({ cap_hit: "cap_turns" });
    expect(capHit({ reason: null, usage: u })).toBe("turns");
    // The reason wins when both name a cap.
    expect(capHit({ reason: "cap_spend", usage: u })).toBe("spend");
    expect(capHit({ reason: "runtime_error", usage: null })).toBeNull();
    expect(capHit({ reason: "runtime_error", usage: usage({ cap_hit: "something_new" }) })).toBeNull();
    expect(capHit({ reason: null, usage: null })).toBeNull();
  });

  it("takes the model key running out as the spend cap", () => {
    expect(capHit({ reason: "key_limit", usage: null })).toBe("spend");
    expect(capHit({ reason: null, usage: usage({ cap_hit: "key_limit" }) })).toBe("spend");
    // So the spend cap is the one highlighted, and a higher one can be offered.
    const plan = suggestLimits(ended({ spend_usd: "0.50" }, "key_limit", { usage: usage({ cost_usd: "0.50" }) }), GRANT, paid("0.50"));
    expect(plan.hit).toBe("spend");
    expect(plan.limits.spend).toBe("0.50");
    expect(plan.note).toContain("The spend cap was hit at $0.50");
    expect(plan.suggestion).toEqual({ label: "Use $1.00", limits: { spend: "1.00" } });
  });
});

describe("money stays exact when a cap is raised", () => {
  it("doubles decimal strings without floats", () => {
    expect(usdDouble("0.50")).toBe("1.00");
    expect(usdDouble("0.04")).toBe("0.08");
    expect(usdDouble("0.1")).toBe("0.20");
    expect(usdDouble("2")).toBe("4.00");
    expect(usdDouble("0.006877")).toBe("0.013754");
    expect(usdDouble("0.000000000001")).toBe("0.000000000002");
    expect(usdDouble("0.995")).toBe("1.99");
  });

  it("gives up on what isn't an amount, or would no longer be one", () => {
    expect(usdDouble("abc")).toBeNull();
    expect(usdDouble(".5")).toBeNull();
    expect(usdDouble("999999999")).toBeNull();
  });

  it("picks the smaller amount exactly", () => {
    expect(usdMin("1.00", "2.00")).toBe("1.00");
    expect(usdMin("4.00", "2.00")).toBe("2.00");
    expect(usdMin("0.30", "0.3")).toBe("0.30");
    expect(usdMin("0.1000000000001", "5")).toBe("5");
    expect(usdMin("1.00", undefined)).toBe("1.00");
    expect(usdMin("1.00", "nonsense")).toBe("1.00");
  });
});

describe("limit fields", () => {
  it("shows a time cap in minutes but keeps its exact seconds", () => {
    expect(shownMinutes(1800)).toBe(30);
    expect(shownMinutes(90)).toBe(1.5);
    expect(shownMinutes(7201)).toBe(120.02);
    expect(shownMinutes(45)).toBe(0.75);
    // Left as shown: the stored seconds, to the second.
    expect(fieldSeconds({ minutes: 1.5, seconds: 90 })).toBe(90);
    expect(fieldSeconds({ minutes: 120.02, seconds: 7201 })).toBe(7201);
    expect(fieldSeconds({ minutes: 1.67, seconds: 100 })).toBe(100);
    // Changed by A: what A typed.
    expect(fieldSeconds({ minutes: 2, seconds: 90 })).toBe(120);
    expect(fieldSeconds({ minutes: 120, seconds: 7201 })).toBe(7200);
    expect(fieldSeconds({ minutes: 45, seconds: null })).toBe(2700);
    // Emptied, zero or negative: no time cap, which `limitsProblem` reports where it matters.
    expect(fieldSeconds({ minutes: null, seconds: 90 })).toBeNull();
    expect(fieldSeconds({ minutes: 0, seconds: null })).toBeNull();
    expect(fieldSeconds({ minutes: -3, seconds: null })).toBeNull();
  });

  it("lowers each limit to what the grant allows, and leaves the rest", () => {
    expect(clampLimits(fields("5.00", 600, 1000), GRANT)).toEqual(fields("2.00", 240, 400, 14_400));
    const within = fields("0.50", 30, null);
    expect(clampLimits(within, GRANT)).toEqual(within);
    // A maximum that isn't whole minutes is kept to the second.
    const tight = clampLimits(fields("0.50", 1.5, null, 90), { wall_clock_s: 80 });
    expect(tight).toEqual(fields("0.50", 1.33, null, 80));
    expect(limitsToCaps(1, tight)).toEqual({ wall_clock_s: 80 });
    // No maximum for a field: nothing to lower it to.
    expect(clampLimits(fields("5.00", 600, 9), { turns: 5 })).toEqual(fields("5.00", 600, 5));
    // What A typed and isn't an amount is left for the form to refuse.
    expect(clampLimits(fields("lots", null, null), GRANT).spend).toBe("lots");
    // A maximum that can't be read lowers nothing (the back end refuses what is over).
    expect(clampLimits(fields("5.00", null, null), { spend_usd: "plenty" }).spend).toBe("5.00");
    expect(clampLimits(within, null)).toEqual(within);
    expect(sameLimits(within, { ...within })).toBe(true);
    expect(sameLimits(within, { ...within, seconds: 1800 })).toBe(false);
  });

  it("asks for a spend cap only when A pays, and for the exact seconds", () => {
    expect(youPay(1)).toBe(false);
    expect(youPay(2)).toBe(true);
    // Mode 3 is paid by A too: the back end refuses it without A's own spend cap.
    expect(youPay(3)).toBe(true);
    expect(youPay(0)).toBe(false);
    expect(limitsToCaps(1, fields("0.50", 30, null))).toEqual({ wall_clock_s: 1800 });
    expect(limitsToCaps(2, fields(" 0.50 ", 1.5, 20, 90))).toEqual({ spend_usd: "0.50", wall_clock_s: 90, turns: 20 });
    expect(limitsToCaps(3, fields("0.50", 30, null))).toEqual({ spend_usd: "0.50", wall_clock_s: 1800 });
    expect(limitsToCaps(1, fields("", 120.02, null, 7201))).toEqual({ wall_clock_s: 7201 });
    // Empty fields ask for no cap of A's own.
    expect(limitsToCaps(1, fields("", null, null))).toEqual({});
  });

  it("names what is wrong with a limit instead of dropping it", () => {
    expect(limitsProblem(2, fields("0.50", 30, 20))).toBeNull();
    expect(limitsProblem(1, fields("", null, null))).toBeNull();
    expect(limitsProblem(2, fields("lots", 30, null))).toContain("spend cap");
    // Where the other person pays there is no spend cap to check.
    expect(limitsProblem(1, fields("lots", 30, null))).toBeNull();
    expect(limitsProblem(1, fields("", 0, null))).toContain("time cap");
    expect(limitsProblem(1, fields("", -30, null))).toContain("time cap");
    expect(limitsProblem(1, fields("", 30, 0))).toContain("turn cap");
    expect(limitsProblem(1, fields("", 30, 2.5))).toContain("turn cap");
    expect(limitsProblem(1, fields("", 30, -4))).toContain("turn cap");
  });
});

describe("limits after an ended task", () => {
  it("are the task's own, to the second, when no cap ended it", () => {
    const plan = suggestLimits(ended({ spend_usd: "0.50", wall_clock_s: 1800, turns: 20 }, "runtime_error"), GRANT);
    expect(plan).toEqual({ limits: fields("0.50", 30, 20, 1800), hit: null, note: null, suggestion: null });

    // Not whole minutes: shown in minutes, sent as it was.
    for (const s of [90, 100, 7201]) {
      const odd = suggestLimits(ended({ wall_clock_s: s }, null), GRANT);
      expect(limitsToCaps(1, odd.limits), `${s} s`).toEqual({ wall_clock_s: s });
    }
  });

  it("never raise the cap that was hit: twice the cap is only offered", () => {
    const plan = suggestLimits(ended({ spend_usd: "0.50", wall_clock_s: 1800 }, "cap_spend"), GRANT, paid("0.50"));
    expect(plan.hit).toBe("spend");
    expect(plan.limits).toEqual(fields("0.50", 30, null, 1800));
    expect(plan.note).toBe("The spend cap was hit at $0.50.");
    expect(plan.suggestion).toEqual({ label: "Use $1.00", limits: { spend: "1.00" } });
  });

  it("never offer more than the grant allows", () => {
    const plan = suggestLimits(ended({ spend_usd: "1.50", wall_clock_s: 1800 }, "cap_spend"), GRANT, paid("1.50"));
    expect(plan.limits.spend).toBe("1.50");
    expect(plan.note).toBe(`The spend cap was hit at $1.50. $2.00 is the most ${SAM} allows.`);
    expect(plan.suggestion).toEqual({ label: "Use $2.00", limits: { spend: "2.00" } });

    const time = suggestLimits(ended({ wall_clock_s: 10_800 }, "cap_wall_clock"), GRANT);
    expect(time.limits.minutes).toBe(180);
    expect(time.note).toBe(`The time cap was hit at 3 h. 4 h is the most ${SAM} allows.`);
    expect(time.suggestion).toEqual({ label: "Use 4 h", limits: { minutes: 240, seconds: 14_400 } });

    const turns = suggestLimits(ended({ turns: 300 }, "cap_turns"), GRANT);
    expect(turns.limits.turns).toBe(300);
    expect(turns.note).toBe(`The turn cap was hit at 300 turns. 400 turns is the most ${SAM} allows.`);
    expect(turns.suggestion).toEqual({ label: "Use 400 turns", limits: { turns: 400 } });
  });

  it("compare amounts as amounts when saying it is the most allowed", () => {
    // Twice $0.50 is exactly the grant's "1": not "the most", and no string mix-up.
    const exact = suggestLimits(ended({ spend_usd: "0.50" }, "cap_spend"), { spend_usd: "1" }, paid("0.50"));
    expect(exact.note).toBe("The spend cap was hit at $0.50.");
    expect(exact.suggestion?.label).toBe("Use $1.00");
    const under = suggestLimits(ended({ spend_usd: "0.60" }, "cap_spend"), { spend_usd: "1" }, paid("0.60"));
    expect(under.note).toBe(`The spend cap was hit at $0.60. $1.00 is the most ${SAM} allows.`);
    expect(under.suggestion).toEqual({ label: "Use $1.00", limits: { spend: "1" } });
  });

  it("say when the cap is already the most the grant allows", () => {
    const plan = suggestLimits(ended({ spend_usd: "2.00" }, "cap_spend"), GRANT);
    expect(plan.hit).toBe("spend");
    expect(plan.limits.spend).toBe("2.00");
    expect(plan.suggestion).toBeNull();
    expect(plan.note).toBe(
      `The spend cap was hit at $2.00, the most ${SAM} allows. Ask the owner of ${SAM} for a higher limit, or make the request smaller.`,
    );
  });

  it("offer twice a time or turn cap", () => {
    const time = suggestLimits(ended({ wall_clock_s: 1800 }, "cap_wall_clock"), GRANT);
    expect(time.hit).toBe("time");
    expect(time.limits.minutes).toBe(30);
    expect(time.note).toBe("The time cap was hit at 30 min.");
    expect(time.suggestion).toEqual({ label: "Use 1 h", limits: { minutes: 60, seconds: 3600 } });

    const odd = suggestLimits(ended({ wall_clock_s: 90 }, "cap_wall_clock"), GRANT);
    expect(odd.suggestion).toEqual({ label: "Use 3 min", limits: { minutes: 3, seconds: 180 } });

    const turns = suggestLimits(ended({ turns: 20 }, null, { usage: usage({ cap_hit: "cap_turns", turns: 20 }) }), GRANT);
    expect(turns.hit).toBe("turns");
    expect(turns.limits.turns).toBe(20);
    expect(turns.note).toBe("The turn cap was hit at 20 turns.");
    expect(turns.suggestion).toEqual({ label: "Use 40 turns", limits: { turns: 40 } });
  });

  it("don't take the other computer's word for a cap stop its own usage contradicts", () => {
    // $0.01 spent of a $0.50 cap, yet "cap_spend": no higher cap is offered.
    const plan = suggestLimits(
      ended({ spend_usd: "0.50" }, "cap_spend", { usage: usage({ cost_usd: "0.01", cap_hit: "cap_spend" }) }),
      GRANT,
    );
    expect(plan.hit).toBe("spend");
    expect(plan.limits.spend).toBe("0.50");
    expect(plan.suggestion).toBeNull();
    expect(plan.note).toBe(
      `${SAM} says the spend cap was hit, but it reported only $0.01 of $0.50 used. Raising the cap may not help.`,
    );

    const time = suggestLimits(ended({ wall_clock_s: 1800 }, "cap_wall_clock", { usage: usage({ wall_clock_s: 60 }) }), GRANT);
    expect(time.suggestion).toBeNull();
    expect(time.note).toContain("reported only 1 min of 30 min used");
    const turns = suggestLimits(ended({ turns: 20 }, "cap_turns", { usage: usage({ turns: 3 }) }), GRANT);
    expect(turns.suggestion).toBeNull();
    expect(turns.note).toContain("reported only 3 turns of 20 used");

    // Even with A's own figure at the cap, a reported cost far below it rules the offer out.
    expect(
      suggestLimits(ended({ spend_usd: "0.50" }, "cap_spend", { usage: usage({ cost_usd: "0.39" }) }), GRANT, paid("0.50"))
        .suggestion,
    ).toBeNull();
  });

  it("offer a higher spend cap only on A's own figure for what was spent", () => {
    const stopped = ended({ spend_usd: "0.50" }, "cap_spend");
    // The other computer's cost alone, at the cap: named, highlighted, no offer.
    const theirs = suggestLimits(stopped, GRANT);
    expect(theirs.hit).toBe("spend");
    expect(theirs.note).toBe("The spend cap was hit at $0.50.");
    expect(theirs.suggestion).toBeNull();
    expect(suggestLimits(stopped, GRANT, { ownSpendUsd: null }).suggestion).toBeNull();
    // A's own figure at or near the cap: offered.
    for (const own of ["0.50", "0.41", "0.40"]) {
      expect(suggestLimits(stopped, GRANT, paid(own)).suggestion?.label, own).toBe("Use $1.00");
    }
    // A's own figure far below it, or not an amount: not offered.
    for (const own of ["0.39", "0.01", "lots"]) expect(suggestLimits(stopped, GRANT, paid(own)).suggestion, own).toBeNull();
    // The grant's most is still said, with nothing to click.
    const most = suggestLimits(ended({ spend_usd: "1.50" }, "cap_spend"), GRANT);
    expect(most.note).toBe(`The spend cap was hit at $1.50. $2.00 is the most ${SAM} allows.`);
    expect(most.suggestion).toBeNull();
  });

  it("offer nothing on a cost the other computer left out, or with no usage record", () => {
    const noCost = suggestLimits(ended({ spend_usd: "0.50" }, "cap_spend", { usage: usage({ cap_hit: "cap_spend" }) }), GRANT, paid("0.50"));
    expect(noCost.hit).toBe("spend");
    expect(noCost.suggestion).toBeNull();
    expect(noCost.note).toBe(
      `${SAM} says the spend cap was hit, but it didn't report what was spent. Raising the cap may not help.`,
    );
    // No record from the attempt that ended: nothing bears the cap stop out, for any cap.
    for (const [caps, reason, cap] of [
      [{ spend_usd: "0.50" }, "cap_spend", "spend cap"],
      [{ wall_clock_s: 1800 }, "cap_wall_clock", "time cap"],
      [{ turns: 20 }, "cap_turns", "turn cap"],
    ] as const) {
      const plan = suggestLimits(ended(caps, reason, { usage: null }), GRANT, { ...paid("0.50"), elapsedS: 4000 });
      expect(plan.suggestion, reason).toBeNull();
      expect(plan.note, reason).toBe(
        `${SAM} says the ${cap} was hit, but it sent no usage record for it. Raising the cap may not help.`,
      );
    }
  });

  it("check a time cap stop against A's own clock too", () => {
    const stopped = ended({ wall_clock_s: 1800 }, "cap_wall_clock", { usage: usage({ wall_clock_s: 1800 }) });
    // The record says 30 min, but the task ended 2 min after A sent it.
    const short = suggestLimits(stopped, GRANT, { elapsedS: 120 });
    expect(short.suggestion).toBeNull();
    expect(short.note).toBe(
      `${SAM} says the time cap was hit, but the task ended 2 min after you sent it, well short of 30 min. Raising the cap may not help.`,
    );
    // Long enough by A's clock (waiting included), and the record agrees.
    expect(suggestLimits(stopped, GRANT, { elapsedS: 4000 }).suggestion?.label).toBe("Use 1 h");
    // A's clock isn't known: the record stands.
    expect(suggestLimits(stopped, GRANT).suggestion?.label).toBe("Use 1 h");
  });

  it("lower the other limits when the grant shrank since", () => {
    const plan = suggestLimits(ended({ spend_usd: "0.50", wall_clock_s: 14_400, turns: 400 }, "cap_spend"), {
      spend_usd: "2.00",
      wall_clock_s: 3600,
      turns: 100,
    });
    expect(plan.limits).toEqual(fields("0.50", 60, 100, 3600));
    expect(plan.suggestion).toBeNull();
  });

  it("lower a cap that is above a grant that shrank, and offer nothing", () => {
    const plan = suggestLimits(ended({ spend_usd: "1.00" }, "cap_spend"), { spend_usd: "0.60" });
    expect(plan.limits.spend).toBe("0.60");
    expect(plan.suggestion).toBeNull();
    expect(plan.note).toBe(
      `The spend cap was hit at $1.00, the most ${SAM} allows. Ask the owner of ${SAM} for a higher limit, or make the request smaller.`,
    );
  });

  it("offer nothing for a cap the other computer had set lower: that wouldn't change it", () => {
    const plan = suggestLimits(
      ended({ wall_clock_s: 14_400 }, "cap_wall_clock", { b_caps: { wall_clock_s: 3600 } }),
      GRANT,
    );
    expect(plan.hit).toBe("time");
    expect(plan.limits.minutes).toBe(240);
    expect(plan.suggestion).toBeNull();
    expect(plan.note).toBe(
      `The time cap was hit at 1 h, a limit ${SAM} set. Raising yours won't change it: ask the owner of ${SAM}, or make the request smaller.`,
    );
  });

  it("offer nothing when the agent's limits aren't known or can't be read", () => {
    const unknown = suggestLimits(ended({ spend_usd: "0.50" }, "cap_spend"), null);
    expect(unknown.limits.spend).toBe("0.50");
    expect(unknown.suggestion).toBeNull();
    expect(unknown.note).toBe("The spend cap was hit at $0.50. Raise it before sending again.");

    const unreadable = suggestLimits(ended({ spend_usd: "0.50" }, "cap_spend"), { spend_usd: "plenty" });
    expect(unreadable.suggestion).toBeNull();
    expect(unreadable.note).toBe("The spend cap was hit at $0.50.");
  });

  it("cope with a cap stop on a task that had no such cap of its own", () => {
    const plan = suggestLimits(ended({}, "cap_turns"), GRANT);
    expect(plan.hit).toBe("turns");
    expect(plan.limits).toEqual(fields("0.50", null, null));
    expect(plan.suggestion).toBeNull();
    expect(plan.note).toBe("The turn cap was hit. Raise it before sending again.");
  });

  it("start fields the task didn't set from the fallback, within the grant", () => {
    const plan = suggestLimits(ended({}, null), { spend_usd: "0.25" }, { fallback: { spend: "0.50", minutes: 30 } });
    expect(plan.limits).toEqual(fields("0.25", 30, null));
  });

  it("keep a name from the other device from reordering the note", () => {
    const rtl = "\u202Enoitnetta";
    const plan = suggestLimits(ended({ spend_usd: "2.00" }, "cap_spend", { peer_name: rtl }), GRANT);
    // The direction mark is gone, the name is quoted, and what is left is isolated.
    expect(plan.note).toContain("the most \u2068Device “noitnetta”\u2069 allows");
    expect(plan.note).not.toContain("\u202E");
  });
});

describe("a resubmitted attempt", () => {
  const t = (id: string, resubmit_of: string | null, caps: Caps, more: Partial<TaskView> = {}) =>
    ({
      local_id: id,
      resubmit_of,
      caps,
      usage: null,
      created_at: "2026-11-18T10:00:00Z",
      updated_at: "2026-11-18T10:00:00Z",
      ...more,
    }) as TaskView;

  it("starts from its first attempt's limits, and is judged by its own record alone", () => {
    const one = t("one", null, { spend_usd: "0.50" }, { usage: usage({ cost_usd: "0.30", wall_clock_s: 100, turns: 5, cap_hit: "cap_spend" }) });
    const two = t("two", "one", { spend_usd: "0.20" }, {
      usage: usage({ cost_usd: "0.15", wall_clock_s: 50, turns: 2 }),
      b_caps: { spend_usd: "0.18" },
      created_at: "2026-11-18T10:05:00Z",
      updated_at: "2026-11-18T10:07:30Z",
    });
    const three = t("three", "two", { spend_usd: "0.05" });
    const all = [three, two, one];
    expect(resendBasis(one, all)).toMatchObject({ caps: { spend_usd: "0.50" }, attempts: 1, elapsedS: 0 });
    // The first attempt's limits; the ended attempt's own record, caps and time. Nothing added up.
    expect(resendBasis(two, all)).toEqual({
      caps: { spend_usd: "0.50" },
      b_caps: undefined,
      attempts: 2,
      usage: two.usage,
      attemptCaps: { spend_usd: "0.18" },
      elapsedS: 150,
    });
    // The last attempt sent no record: none is borrowed from an earlier one.
    expect(resendBasis(three, all)).toMatchObject({ caps: { spend_usd: "0.50" }, attempts: 3, usage: null });
    // An earlier attempt that isn't known here, or a loop: as far as it goes.
    expect(resendBasis(three, [three, two])).toMatchObject({ caps: { spend_usd: "0.20" }, attempts: 2 });
    const a = t("a", "b", {});
    const b = t("b", "a", {});
    expect(resendBasis(a, [a, b]).attempts).toBe(2);
  });

  it("doesn't take a cap hit from an earlier attempt", () => {
    // Attempt 1 was interrupted with "cap_spend" in its record; attempt 2
    // wasn't delivered and has none. Nothing says a cap stopped attempt 2.
    const one = t("one", null, { spend_usd: "0.50" }, { usage: usage({ cost_usd: "0.50", cap_hit: "cap_spend" }) });
    const two = t("two", "one", { spend_usd: "0.20" }, { reason: "undelivered" });
    const over = resendBasis(two, [two, one]);
    const plan = suggestLimits({ ...ended(over.caps, two.reason), usage: over.usage }, GRANT, { ...over, ...paid("0.50") });
    expect(plan).toEqual({ limits: fields("0.50", null, null), hit: null, note: null, suggestion: null });
  });

  it("starts a new task from its first attempt's limits, not from what was left", () => {
    // Attempt 2 hit its $0.20 (what was left of $0.50): the new task starts
    // from $0.50, and with A's own figure at that $0.20, $1.00 is offered, not $0.40.
    const basis = { ...ended({ spend_usd: "0.50" }, "cap_spend"), usage: usage({ cost_usd: "0.20" }) };
    const options = { attempts: 2, attemptCaps: { spend_usd: "0.20" } };
    const plan = suggestLimits(basis, GRANT, { ...options, ...paid("0.20") });
    expect(plan.limits.spend).toBe("0.50");
    expect(plan.note).toBe("The spend cap was hit at $0.50 over 2 attempts.");
    expect(plan.suggestion).toEqual({ label: "Use $1.00", limits: { spend: "1.00" } });
    expect(suggestLimits(basis, GRANT, options).suggestion).toBeNull();
  });

  it("gets the same check of the cap stop as a first attempt", () => {
    // "cap_spend" on attempt 2 with next to nothing spent of what it had.
    const basis = { ...ended({ spend_usd: "0.50" }, "cap_spend"), usage: usage({ cost_usd: "0.02" }) };
    const plan = suggestLimits(basis, GRANT, { attempts: 2, attemptCaps: { spend_usd: "0.20" }, ...paid("0.20") });
    expect(plan.suggestion).toBeNull();
    expect(plan.note).toContain("reported only $0.02 of $0.20 used");
  });
});

describe("the earlier task's agent, skill and payment", () => {
  const agent = (more: Partial<AgentSummary> = {}): AgentSummary =>
    ({
      key: "peer/research",
      skills: [
        { id: "summarise", name: "Summarise", description: "", needs_approval: false },
        { id: "email", name: "Send email", description: "", needs_approval: true },
      ],
      modes: [1, 2],
      default_mode: 1,
      unverified: false,
      ...more,
    }) as AgentSummary;

  it("finds the agent only while it is shared and its safety code is confirmed", () => {
    const task = { agent_key: "peer/research" };
    expect(resendAgent(task, [agent({ key: "peer/ops" }), agent()])?.key).toBe("peer/research");
    expect(resendAgent(task, [agent({ key: "peer/ops" })])).toBeNull();
    expect(resendAgent(task, [agent({ unverified: true })])).toBeNull();
    expect(resendAgent(task, [])).toBeNull();
  });

  it("keeps the skill and payment while the agent still offers them", () => {
    expect(resendChoices({ skill_id: "email", mode: 1 }, agent())).toEqual({
      skillId: "email",
      mode: 1,
      skillChanged: false,
      modeChanged: false,
      payAgain: false,
    });
  });

  it("falls back to what the agent offers now, and says what changed", () => {
    expect(resendChoices({ skill_id: "translate", mode: 2 }, agent({ modes: [1] }))).toEqual({
      skillId: "summarise",
      mode: 1,
      skillChanged: true,
      modeChanged: true,
      payAgain: false,
    });
    // No skill then, none to pick now: nothing changed.
    expect(resendChoices({ skill_id: null, mode: 1 }, agent({ skills: [] }))).toEqual({
      skillId: "",
      mode: 1,
      skillChanged: false,
      modeChanged: false,
      payAgain: false,
    });
  });

  it("starts a new task on the other person paying, never on the agent's default", () => {
    expect(initialMode(agent({ modes: [1, 2], default_mode: 2 }))).toBe(1);
    expect(initialMode(agent({ modes: [2, 1], default_mode: 2 }))).toBe(1);
    expect(initialMode(agent({ modes: [1], default_mode: 1 }))).toBe(1);
    // Only "You pay" is offered: nothing is chosen for A.
    expect(initialMode(agent({ modes: [2], default_mode: 2 }))).toBe(NO_MODE);
    expect(initialMode(agent({ modes: [2, 3], default_mode: 3 }))).toBe(NO_MODE);
    expect(initialMode(agent({ modes: [], default_mode: 2 }))).toBe(NO_MODE);
    // Mode 3 is paid by A too: never what a task starts on.
    expect(initialMode(agent({ modes: [3], default_mode: 3 }))).toBe(NO_MODE);
    expect(initialMode(agent({ modes: [3, 1], default_mode: 3 }))).toBe(1);
    for (const modes of [[1], [2], [3], [1, 2], [1, 3], [2, 3], [1, 2, 3], []]) {
      for (const default_mode of [1, 2, 3]) {
        expect([1, NO_MODE], `${modes} ${default_mode}`).toContain(initialMode(agent({ modes, default_mode })));
      }
    }
  });

  it("asks again after a task A paid for, and never falls back to the agent's default", () => {
    // "You pay" may have been the agent's default at the time, not A's choice: not filled in, whatever the default now.
    for (const default_mode of [1, 2]) {
      expect(resendChoices({ skill_id: "email", mode: 2 }, agent({ default_mode }))).toMatchObject({
        mode: NO_MODE,
        modeChanged: false,
        payAgain: true,
      });
    }
    expect(resendChoices({ skill_id: "email", mode: 2 }, agent({ modes: [2], default_mode: 2 }))).toMatchObject({
      mode: NO_MODE,
      payAgain: true,
    });
    // The same after a Mode 3 task, which A pays for too.
    for (const default_mode of [1, 2, 3]) {
      expect(resendChoices({ skill_id: "email", mode: 3 }, agent({ modes: [1, 2, 3], default_mode }))).toMatchObject({
        mode: NO_MODE,
        modeChanged: false,
        payAgain: true,
      });
    }
    // The other person paying is kept, whatever the default.
    expect(resendChoices({ skill_id: "email", mode: 1 }, agent({ default_mode: 2 }))).toMatchObject({ mode: 1, payAgain: false });
    expect(resendChoices({ skill_id: "email", mode: 1 }, agent({ modes: [1, 3], default_mode: 3 }))).toMatchObject({
      mode: 1,
      payAgain: false,
    });
    // The other person paid, and no longer offers to: "You pay" is not filled in.
    expect(resendChoices({ skill_id: "email", mode: 1 }, agent({ modes: [2], default_mode: 2 }))).toMatchObject({
      mode: NO_MODE,
      modeChanged: true,
      payAgain: false,
    });
    // A mode that is gone, with a default that says "You pay": the other person paying, since it is offered.
    expect(resendChoices({ skill_id: "email", mode: 3 }, agent({ modes: [1, 2], default_mode: 2 }))).toMatchObject({
      mode: 1,
      modeChanged: true,
      payAgain: false,
    });
    // A paid, and that is no longer offered: said as a change, with the other person paying to start on.
    expect(resendChoices({ skill_id: "email", mode: 2 }, agent({ modes: [1], default_mode: 1 }))).toMatchObject({
      mode: 1,
      modeChanged: true,
      payAgain: false,
    });
  });
});

describe("who pays for a follow-up", () => {
  const offers = (modes: number[], default_mode = 1) => ({ modes, default_mode });

  it("keeps the other person paying without asking while that is offered", () => {
    expect(followUpPay({ mode: 1 }, offers([1, 2]))).toEqual({ ask: false, mode: 1 });
    expect(followUpPay({ mode: 1 }, offers([1]))).toEqual({ ask: false, mode: 1 });
    // Whatever the agent's default says.
    expect(followUpPay({ mode: 1 }, offers([1, 2], 2))).toEqual({ ask: false, mode: 1 });
  });

  it("asks after a task A paid for, among what the agent offers now", () => {
    expect(followUpPay({ mode: 2 }, offers([1, 2]))).toEqual({ ask: true, modes: [1, 2], why: "paid" });
    expect(followUpPay({ mode: 2 }, offers([2], 2))).toEqual({ ask: true, modes: [2], why: "paid" });
  });

  it("asks when the task's way of paying is no longer offered", () => {
    expect(followUpPay({ mode: 1 }, offers([2], 2))).toEqual({ ask: true, modes: [2], why: "gone" });
    expect(followUpPay({ mode: 2 }, offers([1]))).toEqual({ ask: true, modes: [1], why: "gone" });
    expect(followUpPay({ mode: 1 }, offers([]))).toEqual({ ask: true, modes: [], why: "gone" });
  });

  it("asks after a Mode 3 task too: A pays for the AI there as well", () => {
    expect(followUpPay({ mode: 3 }, offers([1, 2, 3]))).toEqual({ ask: true, modes: [1, 2, 3], why: "paid" });
    expect(followUpPay({ mode: 3 }, offers([3], 3))).toEqual({ ask: true, modes: [3], why: "paid" });
    expect(followUpPay({ mode: 3 }, offers([1, 2]))).toEqual({ ask: true, modes: [1, 2], why: "gone" });
    expect(followUpPay({ mode: 3 }, null)).toEqual({ ask: true, modes: [3], why: "paid" });
    // The other person paying is still kept when Mode 3 is merely on offer.
    expect(followUpPay({ mode: 1 }, offers([1, 3], 3))).toEqual({ ask: false, mode: 1 });
  });

  it("offers only the task's own way when the agent isn't known", () => {
    expect(followUpPay({ mode: 1 }, null)).toEqual({ ask: false, mode: 1 });
    expect(followUpPay({ mode: 2 }, null)).toEqual({ ask: true, modes: [2], why: "paid" });
  });
});

describe("unsent drafts", () => {
  function memory(): DraftStorage & { items: Map<string, string> } {
    const items = new Map<string, string>();
    return {
      items,
      getItem: (k) => items.get(k) ?? null,
      setItem: (k, v) => void items.set(k, v),
      removeItem: (k) => void items.delete(k),
      key: (i) => [...items.keys()][i] ?? null,
      get length() {
        return items.size;
      },
    };
  }
  const draft: Draft = { prompt: "Summarise the report", skillId: "summarise", mode: 2, spend: "0.75", minutes: 45, turns: null };
  const NOW = Date.parse("2026-11-18T12:00:00Z");
  const KEY = "batonly.draft.v1:peer/research";

  it("keeps one draft per agent", () => {
    const store = memory();
    saveDraft("peer/research", draft, store, NOW);
    saveDraft("peer/ops", { ...draft, prompt: "Check the logs" }, store, NOW);
    expect(loadDraft("peer/research", store, NOW)).toEqual(draft);
    expect(loadDraft("peer/ops", store, NOW)?.prompt).toBe("Check the logs");
    expect(loadDraft("peer/other", store, NOW)).toBeNull();
    clearDraft("peer/research", store);
    expect(loadDraft("peer/research", store, NOW)).toBeNull();
    expect(loadDraft("peer/ops", store, NOW)).not.toBeNull();
  });

  it("gives back \"You pay\" only from a draft written since it stopped being filled in from the agent's default", () => {
    const store = memory();
    const old = { ...draft, savedAt: NOW };
    // Written before #434: the mode may have been the agent's default, not A's choice.
    store.items.set(KEY, JSON.stringify(old));
    expect(loadDraft("peer/research", store, NOW)).toEqual({ ...draft, mode: NO_MODE });
    store.items.set(KEY, JSON.stringify({ ...old, mode: 3 }));
    expect(loadDraft("peer/research", store, NOW)?.mode).toBe(NO_MODE);
    // The other person paying is kept either way.
    store.items.set(KEY, JSON.stringify({ ...old, mode: 1 }));
    expect(loadDraft("peer/research", store, NOW)?.mode).toBe(1);
    // Written since: the mode is A's own.
    saveDraft("peer/research", draft, store, NOW);
    expect(loadDraft("peer/research", store, NOW)?.mode).toBe(2);
    saveDraft("peer/research", { ...draft, mode: 3 }, store, NOW);
    expect(loadDraft("peer/research", store, NOW)?.mode).toBe(3);
    // The mark has to be exactly that.
    store.items.set(KEY, JSON.stringify({ ...old, ownMode: "true" }));
    expect(loadDraft("peer/research", store, NOW)?.mode).toBe(NO_MODE);
  });

  it("forgets a draft whose text was emptied", () => {
    const store = memory();
    saveDraft("peer/research", draft, store, NOW);
    saveDraft("peer/research", { ...draft, prompt: "  \n" }, store, NOW);
    expect(store.items.size).toBe(0);
  });

  it("forgets a draft after two weeks", () => {
    const store = memory();
    saveDraft("peer/research", draft, store, NOW);
    expect(loadDraft("peer/research", store, NOW + DRAFT_TTL_MS - 1)).toEqual(draft);
    expect(loadDraft("peer/research", store, NOW + DRAFT_TTL_MS)).toBeNull();
    // One with no date (or a date in the future beyond reason) isn't trusted to be recent.
    store.items.set(KEY, JSON.stringify(draft));
    expect(loadDraft("peer/research", store, NOW)).toBeNull();
  });

  const peer = (device_id: string, status: PeerView["status"]) => ({ device_id, status }) as PeerView;

  it("removes expired and unreadable drafts, and nothing else", () => {
    const store = memory();
    saveDraft("alice/research", draft, store, NOW);
    saveDraft("alice/ops", draft, store, NOW - DRAFT_TTL_MS);
    saveDraft("bob/research", draft, store, NOW);
    store.items.set("batonly.draft.v1:alice/broken", "not json");
    store.items.set("something.else", "kept");
    pruneDrafts(store, NOW);
    expect([...store.items.keys()].sort()).toEqual([
      "batonly.draft.v1:alice/research",
      "batonly.draft.v1:bob/research",
      "something.else",
    ]);
  });

  it("keeps every draft when the lists are empty or short", () => {
    const store = memory();
    saveDraft("alice/research", draft, store, NOW);
    saveDraft("bob/research", draft, store, NOW);
    const all = ["batonly.draft.v1:alice/research", "batonly.draft.v1:bob/research"];
    // A backend that couldn't start answers with empty lists: that is no
    // evidence that anything was unpaired or unshared.
    expect(unpairedDevices([])).toEqual([]);
    clearDraftsOfDevices(unpairedDevices([]), store);
    pruneDrafts(store, NOW);
    expect([...store.items.keys()].sort()).toEqual(all);
    // A list that doesn't name a device (a read failed, a card is being
    // renewed), or names it paired, with its code changed, or its unpair refused.
    for (const peers of [
      [peer("carol", "paired")],
      [peer("alice", "paired"), peer("bob", "safety_code_changed")],
      [peer("alice", "unpair_unconfirmed")],
    ]) {
      clearDraftsOfDevices(unpairedDevices(peers), store);
      expect([...store.items.keys()].sort()).toEqual(all);
    }
  });

  it("removes a device's drafts only when it was unpaired", () => {
    const store = memory();
    saveDraft("alice/research", draft, store, NOW);
    saveDraft("alice/ops", draft, store, NOW);
    saveDraft("bob/research", draft, store, NOW);
    saveDraft("bobby/research", draft, store, NOW);
    store.items.set("something.else", "kept");
    // The list says Bob's device unpaired this computer.
    expect(unpairedDevices([peer("alice", "paired"), peer("bob", "unpaired_by_peer")])).toEqual(["bob"]);
    clearDraftsOfDevices(["bob"], store);
    expect([...store.items.keys()].sort()).toEqual([
      "batonly.draft.v1:alice/ops",
      "batonly.draft.v1:alice/research",
      "batonly.draft.v1:bobby/research",
      "something.else",
    ]);
    // A unpaired Alice's device: all its agents' drafts go.
    clearDraftsOfDevices(["alice"], store);
    expect([...store.items.keys()].sort()).toEqual(["batonly.draft.v1:bobby/research", "something.else"]);
  });

  it("ignores what it can't read instead of failing", () => {
    const store = memory();
    const at = `"savedAt": ${NOW}`;
    for (const bad of ["not json", "null", "[]", `{"prompt": 5, ${at}}`, `{"prompt": "   ", ${at}}`, JSON.stringify({ prompt: "x".repeat(70_000), savedAt: NOW })]) {
      store.items.set(KEY, bad);
      expect(loadDraft("peer/research", store, NOW), bad).toBeNull();
    }
    // Odd fields fall back; the text is still kept.
    store.items.set(KEY, `{"prompt": "Hi", "mode": "2", "minutes": -5, "turns": "many", ${at}}`);
    expect(loadDraft("peer/research", store, NOW)).toEqual({ prompt: "Hi", skillId: "", mode: 0, spend: "", minutes: null, turns: null });
  });

  it("works without storage, and with storage that throws", () => {
    expect(loadDraft("peer/research", null)).toBeNull();
    expect(() => saveDraft("peer/research", draft, null)).not.toThrow();
    expect(() => clearDraft("peer/research", null)).not.toThrow();
    expect(() => pruneDrafts(null)).not.toThrow();
    expect(() => clearDraftsOfDevices(["peer"], null)).not.toThrow();
    const fail = () => {
      throw new Error("blocked");
    };
    const broken: DraftStorage = { getItem: fail, setItem: fail, removeItem: fail, key: fail, length: 1 };
    expect(loadDraft("peer/research", broken)).toBeNull();
    expect(() => saveDraft("peer/research", draft, broken)).not.toThrow();
    expect(() => clearDraft("peer/research", broken)).not.toThrow();
    expect(() => pruneDrafts(broken)).not.toThrow();
    expect(() => clearDraftsOfDevices(["peer"], broken)).not.toThrow();
  });
});

describe("restoreFailedNote", () => {
  const files = "a.pdf, b.txt";
  const note = (code: string) => restoreFailedNote({ code, params: {} }, files);

  it("says why the earlier task's files weren't attached, and always what to do", () => {
    expect(note("dialog_open")).toBe(
      "Another confirmation was open, so the files from the earlier task (a.pdf, b.txt) weren't attached. Attach again what the task needs.",
    );
    expect(note("busy")).toContain("already open");
    expect(note("task_changed")).toContain("That task changed meanwhile");
    expect(note("agent_unavailable")).toContain("can't be sent to any more");
    for (const code of ["dialog_open", "busy", "task_changed", "agent_unavailable"]) {
      expect(note(code)).toMatch(/ttach again what the task needs\.$/);
      expect(note(code)).toContain(files);
    }
  });

  it("has a general line for anything else, a plain string included", () => {
    const general = "The files from the earlier task (a.pdf, b.txt) couldn't be attached again. Attach again what the task needs.";
    expect(note("internal")).toBe(general);
    expect(note("not_restorable")).toBe(general);
    expect(restoreFailedNote("boom", files)).toBe(general);
    expect(restoreFailedNote(undefined, files)).toBe(general);
  });
});
