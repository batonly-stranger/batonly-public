import { describe, expect, it } from "vitest";
import { initialMode, followUpPay, resendChoices } from "./resend";
import { FREE_MODE, freeChoiceLabel, freeUsedUp, modeChoiceLabel, starterReasonWords, starterRefusalWords, freeLeft, freeOfferText, freeTaskLine, freeTasksOf, freeUsedUpText, offeredModes } from "./starter";
import type { AgentSummary } from "./types";

const agent = (over: Partial<AgentSummary> = {}): Pick<AgentSummary, "modes" | "starter" | "peer_name"> => ({
  modes: [2],
  peer_name: "Sam",
  starter: { used: 1, of: 3, spend_usd: "0.25" },
  ...over,
});
const SAM = "\u2068Device “Sam”\u2069";

describe("freeTasksOf", () => {
  it("applies to an agent A pays for, with the free tasks the card gave", () => {
    expect(freeTasksOf(agent())).toEqual({ used: 1, of: 3, spend_usd: "0.25" });
    expect(freeTasksOf(agent({ modes: [2, 3] }))).not.toBeNull();
  });
  it("never to an agent that offers Mode 1, or not Mode 2, or with nothing in `starter`", () => {
    expect(freeTasksOf(agent({ modes: [1, 2] }))).toBeNull();
    expect(freeTasksOf(agent({ modes: [3] }))).toBeNull();
    expect(freeTasksOf(agent({ starter: null }))).toBeNull();
    expect(freeTasksOf(agent({ starter: undefined }))).toBeNull();
  });
  it("not on a count that isn't whole numbers", () => {
    expect(freeTasksOf(agent({ starter: { used: 1.5, of: 3, spend_usd: "0.25" } }))).toBeNull();
    expect(freeTasksOf(agent({ starter: { used: 0, of: 0, spend_usd: "0.25" } }))).toBeNull();
  });
});

describe("what is left and what is offered", () => {
  it("never counts below zero", () => {
    expect(freeLeft({ used: 1, of: 3, spend_usd: "0.25" })).toBe(2);
    expect(freeLeft({ used: 5, of: 3, spend_usd: "0.25" })).toBe(0);
  });
  it("puts the free task first while one is left", () => {
    expect(offeredModes(agent())).toEqual([FREE_MODE, 2]);
    expect(offeredModes(agent({ modes: [2, 3] }))).toEqual([FREE_MODE, 2, 3]);
  });
  it("offers only what the agent does when none is left or the agent has none", () => {
    expect(offeredModes(agent({ starter: { used: 3, of: 3, spend_usd: "0.25" } }))).toEqual([2]);
    expect(offeredModes(agent({ starter: null }))).toEqual([2]);
    expect(offeredModes(agent({ modes: [1] }))).toEqual([1]);
  });
  it("a new task starts on the free task; with none left, A chooses", () => {
    expect(initialMode(agent())).toBe(FREE_MODE);
    expect(initialMode(agent({ starter: { used: 3, of: 3, spend_usd: "0.25" } }))).toBe(0);
  });
  it("a task sent again keeps the free way only while one is left", () => {
    const task = { skill_id: null, mode: FREE_MODE };
    const a = { ...agent(), skills: [], plain_chat: "auto" as const };
    expect(resendChoices(task, a)).toMatchObject({ mode: FREE_MODE, modeChanged: false });
    expect(resendChoices(task, { ...a, starter: { used: 3, of: 3, spend_usd: "0.25" } })).toMatchObject({ mode: 0, modeChanged: true });
  });
  it("a follow-up of a free task goes on free while one is left, else A chooses", () => {
    expect(followUpPay({ mode: FREE_MODE }, agent())).toEqual({ ask: false, mode: FREE_MODE });
    expect(followUpPay({ mode: FREE_MODE }, agent({ starter: { used: 3, of: 3, spend_usd: "0.25" } }))).toEqual({ ask: true, modes: [2], why: "gone" });
  });
});

describe("the words", () => {
  it("name the other person, the place in the free tasks and the limit", () => {
    expect(freeChoiceLabel(agent(), { used: 1, of: 3, spend_usd: "0.25" })).toBe(`${SAM} pays (free task 2 of 3, up to $0.25)`);
    expect(freeOfferText(agent(), { used: 0, of: 3, spend_usd: "0.25" })).toBe(`${SAM} pays for your first 3 tasks. Up to $0.25 each.`);
    expect(freeOfferText(agent(), { used: 0, of: 1, spend_usd: "0.05" })).toBe(`${SAM} pays for your first task. Up to $0.05 each.`);
    expect(freeUsedUpText(agent(), { used: 3, of: 3, spend_usd: "0.25" })).toBe(`You've used ${SAM}'s 3 free tasks. Add your AI key to keep going.`);
    expect(freeUsedUpText(agent(), { used: 1, of: 1, spend_usd: "0.25" })).toBe(`You've used ${SAM}'s 1 free task. Add your AI key to keep going.`);
  });
  it("never say starter, Mode 1 or allowance", () => {
    const free = { used: 3, of: 3, spend_usd: "0.25" };
    for (const w of [freeChoiceLabel(agent(), free), freeOfferText(agent(), free), freeUsedUpText(agent(), free)]) {
      expect(w).not.toMatch(/starter|mode 1|allowance/i);
    }
  });
  it("label a task only with a valid place", () => {
    const task = (starter: unknown) => ({ peer_name: "Sam", starter: starter as { used: number; of: number } | null });
    expect(freeTaskLine(task({ used: 2, of: 3 }))).toBe(`Free task 2 of 3: ${SAM} pays for it.`);
    for (const bad of [null, undefined, { used: 0, of: 3 }, { used: 4, of: 3 }, { used: 1.5, of: 3 }]) {
      expect(freeTaskLine(task(bad))).toBeNull();
    }
  });
});

describe("the refusal and stop words", () => {
  const free = { used: 1, of: 3, spend_usd: "0.25" };
  it("name the device for each refusal and never the code", () => {
    expect(starterRefusalWords("starter_used_up", "Sam")).toBe(`You've used all of ${SAM}'s free tasks on this agent. Add your AI key to send it yourself.`);
    expect(starterRefusalWords("starter_unavailable", "Sam")).toBe(`${SAM}'s free tasks are paused for now. Try later, or use your own AI key.`);
    expect(starterRefusalWords("mode_not_allowed", "Sam")).toBeNull();
    expect(starterRefusalWords(null, "Sam")).toBeNull();
  });
  it("say a stop at the limit only on a task that was a free one", () => {
    const t = (more: object) => ({ reason: "cap_spend", peer_name: "Sam", starter: { used: 1, of: 3 }, ...more }) as Parameters<typeof starterReasonWords>[0];
    expect(starterReasonWords(t({}), free)).toBe(`Stopped at ${SAM}'s $0.25 limit for free tasks.`);
    expect(starterReasonWords(t({}), null)).toBe(`Stopped at ${SAM}'s limit for free tasks.`);
    expect(starterReasonWords(t({ starter: null }), free)).toBeNull();
    expect(starterReasonWords(t({ reason: "cap_turns" }), free)).toBeNull();
  });
  it("label each way of paying, and find when none is left", () => {
    expect(modeChoiceLabel(agent(), FREE_MODE)).toBe(`${SAM} pays (free task 2 of 3, up to $0.25)`);
    expect(modeChoiceLabel(agent(), 2)).toBe("You pay");
    expect(modeChoiceLabel(agent({ starter: null }), FREE_MODE)).toBe("The owner hosts and pays");
    expect(freeUsedUp(agent())).toBeNull();
    expect(freeUsedUp(agent({ starter: { used: 3, of: 3, spend_usd: "0.25" } }))).not.toBeNull();
    expect(freeUsedUp(null)).toBeNull();
  });
});
