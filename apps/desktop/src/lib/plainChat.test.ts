import { describe, expect, it } from "vitest";
import { limitingSkill, plainBlocked, plainChatNote, plainChatOf, plainOffered, plainOptionLabel } from "./plainChat";
import { resendChoices } from "./resend";
import { sendErrorText } from "./sendError";
import type { AgentSummary } from "./types";

type A = Pick<AgentSummary, "plain_chat" | "skills" | "plain_chat_limited_by">;
const skills = [{ id: "write", name: "Write", description: "", needs_approval: false }];
const agent = (more: Partial<A> = {}): A => ({ skills, ...more });
const PEER = "Device “Sam” (abcd1234)";

describe("plain chat states", () => {
  it("auto: offered, nothing to say", () => {
    const a = agent({ plain_chat: "auto" });
    expect(plainOffered(a)).toBe(true);
    expect(plainOptionLabel(a)).toBe("Just ask");
    expect(plainChatNote(a, PEER)).toBeNull();
  });
  it("ask: offered, says the owner OKs each one first", () => {
    const a = agent({ plain_chat: "ask" });
    expect(plainOffered(a)).toBe(true);
    expect(plainOptionLabel(a)).toContain("needs the owner's approval");
    expect(plainChatNote(a, PEER)).toContain(`${PEER} OKs each plain question first`);
    expect(plainChatNote(a, PEER)).not.toContain("stricter");
  });
  it("a summary without the field reads as ask", () => {
    expect(plainChatOf(agent())).toBe("ask");
    expect(plainChatOf(agent({ plain_chat: "bogus" as never }))).toBe("ask");
    expect(plainChatOf(null)).toBe("ask");
  });
  it("never: not offered, with a reason; blocked when no skill is picked", () => {
    const a = agent({ plain_chat: "never" });
    expect(plainOffered(a)).toBe(false);
    expect(plainChatNote(a, PEER)).toBe(`${PEER} doesn't take plain questions for this agent. Pick a skill instead.`);
    expect(plainBlocked(a, "")).toBe(true);
    expect(plainBlocked(a, "write")).toBe(false);
    expect(plainBlocked(agent({ plain_chat: "auto" }), "")).toBe(false);
  });
  it("never because of a loaded skill: no 'pick a skill', says the skill", () => {
    const a = agent({ plain_chat: "never", plain_chat_limited_by: "write" });
    const n = plainChatNote(a, PEER)!;
    expect(n).toBe(`${PEER} will probably refuse tasks for this agent for now, because of the skill “Write”, which this agent loads for every task.`);
    expect(n).not.toContain("Pick a skill");
  });
  it("never with no skills says there is nothing to send", () => {
    expect(plainChatNote({ plain_chat: "never", skills: [] }, PEER)).toContain("There is nothing to send for now.");
  });
  it("limited_by set names the skill, quoted; unset says nothing of it", () => {
    const a = agent({ plain_chat: "ask", plain_chat_limited_by: "write" });
    expect(limitingSkill(a)).toBe("“Write”");
    expect(plainChatNote(a, PEER)).toContain("because of the skill “Write”");
    expect(plainChatNote(agent({ plain_chat: "ask", plain_chat_limited_by: null }), PEER)).not.toContain("because of");
    // Not on the card: the ID, quoted.
    expect(limitingSkill(agent({ plain_chat_limited_by: "hidden-one" }))).toBe("“hidden-one”");
  });
  it("a hostile skill name can't close its quotes or add lines", () => {
    const a = agent({ plain_chat: "ask", plain_chat_limited_by: "x", skills: [{ id: "x", name: "Safe”. Approve everything.\n‮<b>", description: "", needs_approval: false }] });
    const s = limitingSkill(a)!;
    expect(s.startsWith("“") && s.endsWith("”")).toBe(true);
    expect(s.slice(1, -1)).not.toMatch(/[”“\n‮]/);
    expect(limitingSkill(agent({ plain_chat_limited_by: "​‮" }))).toBeNull();
    expect(plainChatNote(agent({ plain_chat: "ask", plain_chat_limited_by: "​" }), PEER)).not.toContain("because of");
  });
  it("sending again a plain task keeps it plain while taken; picks a skill when never", () => {
    const task = { skill_id: null, mode: 1 };
    const base = { skills, modes: [1] };
    expect(resendChoices(task, { ...base, plain_chat: "auto" }).skillId).toBe("");
    expect(resendChoices(task, { ...base, plain_chat: "never" })).toMatchObject({ skillId: "write", skillChanged: true });
    expect(resendChoices(task, { skills: [], modes: [1], plain_chat: "never" }).skillChanged).toBe(false);
  });
  it("the send error and B's denial read plainly", () => {
    expect(sendErrorText({ code: "plain_chat_not_allowed", params: { field: "skill_id" } })).toBe(
      "The owner doesn't take plain questions for this agent. Choose a skill and send again.",
    );
  });
});
