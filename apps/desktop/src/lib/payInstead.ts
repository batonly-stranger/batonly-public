// "Send again, you pay" and "Use my key automatically when free tasks run out" (12q A3, starter-tasks.md § 5): what the
// task page and Settings say. Pure helpers, tested in payInstead.test.ts. The back end decides every one of them.

import { api } from "./api";
import { isUsd, usd, usdBelow } from "./format";
import { FREE_MODE, who } from "./starter";
import type { AgentSummary, AutoPay, TaskView } from "./types";

/**
 * A task A sent as a free task: without a key, to an agent A pays for (A's own record is the back end's: it refuses a
 * task that wasn't). B's admission (`starter`) settles it; otherwise a Mode 1 task to an agent that offers Mode 2
 * and not Mode 1 can only have been one.
 */
export function sentAsFree(task: Pick<TaskView, "starter" | "mode">, agent: Pick<AgentSummary, "modes"> | null): boolean {
  if (task.starter) return true;
  return task.mode === FREE_MODE && !!agent && !agent.modes.includes(FREE_MODE) && agent.modes.includes(2);
}

/** A's own record that this free task was sent again as a task A paid for: the paid task holds it (`paid_instead.of_task`), not this one. */
export function replacedByPaid(task: Pick<TaskView, "local_id">, tasks: Pick<TaskView, "paid_instead">[]): boolean {
  return tasks.some((t) => t.paid_instead?.of_task === task.local_id);
}

/**
 * "Send again, you pay" is offered for an ended free task A hasn't paid for in its place (`tasks`: the tasks held, one
 * of which may be that paid task) and that has no files (the back end refuses any other, and says why). `ended` is
 * whether nothing more will happen to the task.
 */
export function payInsteadOffered(
  task: Pick<TaskView, "local_id" | "starter" | "mode" | "paid_instead" | "attachments">,
  agent: Pick<AgentSummary, "modes"> | null,
  ended: boolean,
  tasks: Pick<TaskView, "paid_instead">[] = [],
): boolean {
  return ended && !task.paid_instead && !replacedByPaid(task, tasks) && task.attachments.length === 0 && sentAsFree(task, agent);
}

/** Said on a free task B refused as used up, when A has already sent it again as a task A paid for: "Add your AI key" would be stale. */
export function usedUpAndPaidLine(peerName: string | null | undefined): string {
  return `${who(peerName)}'s free tasks were used up. It was sent again as a task you paid for.`;
}

/** On a task A's setting sent at A's own cost, because none was left. Null on any other. */
export function paidInsteadLine(task: Pick<TaskView, "paid_instead" | "peer_name">): string | null {
  if (!task.paid_instead?.auto) return null;
  return `You paid: ${who(task.peer_name)}'s free tasks are used up.`;
}

/** Why "use my key automatically" didn't pay for a refused free task; the user's own button is still there. */
export function autoPayNoteLine(task: Pick<TaskView, "auto_pay_note">): string | null {
  switch (task.auto_pay_note) {
    case "daily_limit":
      return "Your key wasn't used automatically: that would go over your limit for the day. You can still send it yourself.";
    case "not_sent":
      return "Your key wasn't used automatically: the send didn't go through, for example because your spending limit is now lower than this setting's. You can still send it yourself.";
    default:
      return null;
  }
}

/** Said when the setting turned out to be different from what a free note said, and nothing was sent. */
export const AUTO_PAY_CHANGED = "Your setting for using your key automatically changed. Check the note, then send again.";

/** The opt-in's copy: both cases it covers, and that nothing is spent without it. */
export const AUTO_PAY_TITLE = "Use my key automatically when free tasks run out";
export const AUTO_PAY_HELP =
  "When a free task is refused because the free tasks are used up, or a new task's agent shows none left, Batonly " +
  "sends it once as a task you pay for with your AI key, without asking. It says so on the task. Off by default: " +
  "otherwise nothing of yours is spent unless you choose it.";

/** What is wrong with the cap and the optional 24 h total as typed, or null (the back end checks them again). */
export function autoPayProblem(spend: string, daily: string): string | null {
  if (!isUsd(spend) || !usdBelow("0", spend)) return "Enter the most each task may spend as an amount above $0, like 0.50.";
  if (daily.trim() !== "") {
    if (!isUsd(daily)) return "Enter the most for 24 hours as an amount in dollars, like 1.50, or leave it empty.";
    if (usdBelow(daily, spend)) return "The most for 24 hours can't be less than the most for one task.";
  }
  return null;
}

/** The setting as it stands, when on. */
export function autoPaySummary(a: AutoPay): string {
  return a.daily
    ? `On: up to ${usd(a.spend)} for each task, up to ${usd(a.daily)} in 24 hours.`
    : `On: up to ${usd(a.spend)} for each task, and three times that in 24 hours.`;
}

/**
 * Said under "On: up to $X" when A's own spending limit per task (`limit`, a decimal string; null when it can't be read,
 * and then nothing is said) is now below that cap: the back end doesn't send the task (`not_sent`) until one is changed.
 * That holds for the automatic sends, which carry the setting's cap; a send that carried its own lower cap would go
 * at the lower of the two (`send_free_task`), so a caller that passes one must not show this line.
 */
export function autoPayAboveLimitLine(a: Pick<AutoPay, "spend">, limit: string | null): string | null {
  if (limit === null || !isUsd(limit) || !usdBelow(limit, a.spend)) return null;
  return `Your spending limit is now ${usd(limit)} for each task, lower than this setting's ${usd(a.spend)}. Until you raise your limit or lower this setting, your key won't be used automatically.`;
}

/** Whether A's setting is on; null when it can't be read (the words then promise nothing). */
export function autoPayOn(): Promise<boolean | null> {
  return api.autoPay().then(
    (a) => a !== null,
    () => null,
  );
}
