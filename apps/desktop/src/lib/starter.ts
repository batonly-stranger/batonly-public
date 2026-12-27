// B's free tasks for this person (12q, starter-tasks.md § 5; ui-contract.md `starter`): what the Send dialog and the
// task page say about them. Pure helpers, tested in starter.test.ts. The back end decides whether a send is a free
// task and B's admission decides whether one is left; nothing here replaces either. The app's words never say
// "starter", "Mode 1" or "allowance".

import { modeLabel, quotedDevice, usd } from "./format";
import type { AgentSummary, FreeTasks, TaskView } from "./types";

/** The way of paying a free task is sent in: Mode 1 (B hosts and pays), with no key of A's. */
export const FREE_MODE = 1;

/**
 * The free tasks this agent gives, where they apply: an agent A pays for (Mode 2 offered, Mode 1 not) with a grant
 * that has them. Null otherwise, whatever a card says.
 */
export function freeTasksOf(agent: Pick<AgentSummary, "modes" | "starter">): FreeTasks | null {
  const s = agent.starter;
  if (!s || agent.modes.includes(FREE_MODE) || !agent.modes.includes(2)) return null;
  if (![s.used, s.of].every(Number.isSafeInteger) || s.of < 1) return null;
  return s;
}

/** Free tasks left on the card: never below zero (a lowered grant can sit under a count). */
export function freeLeft(free: FreeTasks): number {
  return Math.max(0, free.of - free.used);
}

/**
 * The ways of paying a task to `agent` can be sent in: what the agent offers, and a free task while one is left.
 * A free task goes first: it is what a new task starts on.
 */
export function offeredModes(agent: Pick<AgentSummary, "modes" | "starter">): number[] {
  const free = freeTasksOf(agent);
  return free && freeLeft(free) > 0 ? [FREE_MODE, ...agent.modes] : agent.modes;
}

// The name isolated (U+2068 … U+2069), as `isolate` in resend.ts does; not imported, as resend.ts uses this file.
export const who = (peerName: string | null | undefined) => `\u2068${quotedDevice(peerName, "The other person")}\u2069`;

const tasks = (n: number) => `${n} free task${n === 1 ? "" : "s"}`;

/** The choice that sends a free task: "Device “Sam” pays (free task 2 of 3, up to $0.25)". */
export function freeChoiceLabel(agent: Pick<AgentSummary, "peer_name">, free: FreeTasks): string {
  return `${who(agent.peer_name)} pays (free task ${free.used + 1} of ${free.of}, up to ${usd(free.spend_usd)})`;
}

/**
 * Said under the choice while it is selected. `autoPayOn`: A's setting "Use my key automatically when free tasks run
 * out" (null: not known). With it on, a send the card shows none left for goes as a task A pays for (the back end
 * decides), so the sentence says so; without knowing, it doesn't promise.
 */
export function freeSelectedText(autoPayOn: boolean | null): string {
  if (autoPayOn === false) return "Nothing of yours is spent, and no AI key is used.";
  if (autoPayOn === true) {
    return "Nothing of yours is spent while free tasks last. When they run out, your setting uses your AI key.";
  }
  return "Nothing of yours is spent, and no AI key is used, unless you've set Batonly to use your key when free tasks run out.";
}

/** The words of one way of paying: the free choice with its place and limit, any other as `modeLabel`. */
export function modeChoiceLabel(agent: Pick<AgentSummary, "modes" | "starter" | "peer_name">, mode: number): string {
  const free = freeTasksOf(agent);
  return mode === FREE_MODE && free ? freeChoiceLabel(agent, free) : modeLabel(mode);
}

/** Whether the agent gives free tasks and none is left: what a task sent free, or a draft of one, runs into. */
export function freeUsedUp(agent: Pick<AgentSummary, "modes" | "starter"> | null): FreeTasks | null {
  const free = agent ? freeTasksOf(agent) : null;
  return free && freeLeft(free) === 0 ? free : null;
}

/** After the last one, or when B's card says none is left (B decides when A sends). */
export function freeUsedUpText(agent: Pick<AgentSummary, "peer_name">, free: FreeTasks): string {
  return `You've used ${who(agent.peer_name)}'s ${tasks(free.of)}. Add your AI key to keep going.`;
}

/** What an agent's free tasks are, as a line for where the agent is shown. */
export function freeOfferText(agent: Pick<AgentSummary, "peer_name">, free: FreeTasks): string {
  return `${who(agent.peer_name)} pays for your first ${free.of === 1 ? "task" : `${free.of} tasks`}. Up to ${usd(free.spend_usd)} each.`;
}

/** "Free task 2 of 3", on a task A sent without a key that B admitted as one of its free tasks. Null for any other. */
export function freeTaskLine(task: Pick<TaskView, "starter" | "peer_name">): string | null {
  const s = task.starter;
  if (!s || !Number.isSafeInteger(s.used) || !Number.isSafeInteger(s.of) || s.used < 1 || s.used > s.of) return null;
  return `Free task ${s.used} of ${s.of}: ${who(task.peer_name)} pays for it.`;
}

/**
 * The words for B's refusal of a free task (`starter_used_up`, `starter_unavailable`), before or after sending; null
 * for any other code. The backend's own words say "B"; the app names the device.
 */
export function starterRefusalWords(code: string | null | undefined, peerName: string | null | undefined): string | null {
  switch (code) {
    case "starter_used_up":
      return `You've used all of ${who(peerName)}'s free tasks on this agent. Add your AI key to send it yourself.`;
    case "starter_unavailable":
      return `${who(peerName)}'s free tasks are paused for now. Try later, or use your own AI key.`;
    default:
      return null;
  }
}

/** The app's words for what a free task ended with, where it has its own; null for any other reason. */
export function starterReasonWords(
  task: Pick<TaskView, "reason" | "peer_name" | "starter">,
  free: FreeTasks | null,
): string | null {
  const refusal = starterRefusalWords(task.reason, task.peer_name);
  if (refusal) return refusal;
  switch (task.reason) {
    case "cap_spend":
      // Only a task that was a free one: another task's cap is A's own.
      if (!task.starter) return null;
      return free && Number.isFinite(Number(free.spend_usd))
        ? `Stopped at ${who(task.peer_name)}'s ${usd(free.spend_usd)} limit for free tasks.`
        : `Stopped at ${who(task.peer_name)}'s limit for free tasks.`;
    default:
      return null;
  }
}
