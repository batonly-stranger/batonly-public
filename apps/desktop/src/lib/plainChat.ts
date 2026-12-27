// "Just ask": a task with no skill, by the agent's `plain_chat` (#444, ui-contract § 2.3).
//
// The back end resolves the policy (`AgentSummary.plain_chat`, `plain_chat_limited_by`); nothing
// here derives it. Words follow the wording catalogue (`plain_questions.a`). The skill that limited
// it is the other computer's text: it comes back quoted (`quotedName`), never bare.

import { quotedName } from "./format";
import type { AgentSummary } from "./types";

export type PlainChat = "auto" | "ask" | "never";

/** A summary stored without the field reads as `ask`, the safe middle (§ 2.3). */
export function plainChatOf(agent: Pick<AgentSummary, "plain_chat"> | null | undefined): PlainChat {
  const p = agent?.plain_chat;
  return p === "auto" || p === "never" ? p : "ask";
}

/** Whether "Just ask" is offered at all. */
export function plainOffered(agent: Pick<AgentSummary, "plain_chat"> | null | undefined): boolean {
  return plainChatOf(agent) !== "never";
}

/**
 * The skill that made plain questions stricter, named for a sentence of the app's own: its card
 * name when the card lists it, else its ID, always quoted. Null when none, or nothing of it can be
 * shown (the sentence then leaves the skill out rather than naming a blank).
 */
export function limitingSkill(
  agent: Pick<AgentSummary, "skills" | "plain_chat_limited_by">,
): string | null {
  const id = agent.plain_chat_limited_by;
  if (typeof id !== "string" || id === "") return null;
  const onCard = agent.skills.find((s) => s.id === id);
  return quotedName(onCard?.name) ?? quotedName(id);
}

/** The option's label in the skill choice. */
export function plainOptionLabel(agent: Pick<AgentSummary, "plain_chat">): string {
  return plainChatOf(agent) === "ask" ? "Just ask — needs the owner's approval" : "Just ask";
}

/**
 * The line under the skill choice for this agent, or null when nothing needs saying. `peer` is the
 * device already named the way the page names it (quoted, with its short ID); `skill` is from
 * `limitingSkill`. Every part that came from the other computer arrives here already quoted.
 */
export function plainChatNote(
  agent: Pick<AgentSummary, "plain_chat" | "skills" | "plain_chat_limited_by">,
  peer: string,
): string | null {
  const mode = plainChatOf(agent);
  const skill = limitingSkill(agent);
  const because = skill ? ` It is stricter because of the skill ${skill}, which this agent loads for every task.` : "";
  if (mode === "auto") return null;
  if (mode === "ask") return `${peer} OKs each plain question first, and has a limited time to answer. Nothing is spent while you wait.${because}`;
  // A loaded skill makes the agent `never` for every task, a picked skill too: choosing another would not help.
  if (skill) {
    return `${peer} will probably refuse tasks for this agent for now, because of the skill ${skill}, which this agent loads for every task.`;
  }
  if (agent.skills.length === 0) {
    return `${peer} hasn't shared any skills with this agent yet, and plain questions are off. There is nothing to send for now.${because}`;
  }
  return `${peer} doesn't take plain questions for this agent. Pick a skill instead.${because}`;
}

/** A send with no skill can't go: plain questions are off and there is no skill to pick. */
export function plainBlocked(
  agent: Pick<AgentSummary, "plain_chat" | "skills"> | null | undefined,
  skillId: string,
): boolean {
  return !!agent && skillId === "" && plainChatOf(agent) === "never";
}
