// Words for Settings → AI billing. The Rust side sends codes and
// parameters (src-tauri/src/billing.rs); every sentence is written here.

import type { BillingStatus, IpcError, KeyCheck } from "./types";
import { usd } from "./format";

/**
 * Whether A pays for the AI in this mode, with their own OpenRouter credit:
 * "You pay" (Mode 2), and Mode 3, which uses the same key of A's and also
 * runs the agent's tools on A's computer. Such a mode is only ever A's own
 * choice: never preselected, and never carried over from an earlier task.
 */
export function paysForAi(mode: number): boolean {
  return mode === 2 || mode === 3;
}

/** Whether a task in `mode` can't be sent until A sets up paying for AI. */
export function needsBillingSetup(mode: number, status: BillingStatus | null): boolean {
  return paysForAi(mode) && status !== null && status.needed && status.state !== "set";
}

/** A problem from the Rust side, or whatever else was thrown. */
export function asIpcError(e: unknown): IpcError {
  if (typeof e === "object" && e !== null && typeof (e as IpcError).code === "string") {
    const params = (e as IpcError).params;
    return { code: (e as IpcError).code, params: typeof params === "object" && params !== null ? params : {} };
  }
  return { code: "unknown", params: {} };
}

/** The short status: "Not set up", "Set (…abcd)" or "Not working". */
export function billingStateLabel(status: BillingStatus, checkFailed: boolean): string {
  if (status.state === "not_set") return "Not set up";
  // The file is there, but Batonly can't open it: that isn't "not set up", and the key may be fine.
  if (status.state === "unusable" && status.problem?.code === "unreadable") return "Can't read the key file";
  if (status.state === "unusable" || checkFailed) return "Not working";
  return status.last4 ? `Set (…${status.last4})` : "Set";
}

/** What went wrong, in plain words. */
export function billingErrorText(error: IpcError): string {
  const p = error.params;
  const file = typeof p.path === "string" ? ` (${p.path})` : "";
  switch (error.code) {
    case "empty":
      return "There's no key yet. Paste your OpenRouter management key, then press Save.";
    case "bad_format":
      return "That doesn't look like a key: it has spaces or characters a key can't have. Copy it again from OpenRouter.";
    case "not_set":
      return "No key is saved yet. Paste one first.";
    case "symlink":
      return `The saved key${file} is a link to another file, so Batonly won't use it. Press Remove, then save your key again.`;
    case "not_regular_file":
      return `Something that isn't a file is where Batonly keeps the key${file}. Move it away, then save your key again.`;
    case "wrong_owner":
      return `The saved key${file} belongs to another user of this computer, so Batonly won't use it.`;
    case "hard_linked":
      return `The saved key${file} is one file under two names (a hard link), so removing it here would leave the key on disk under the other name. Save your key again here: Batonly then keeps it in a new file of its own. The old file stays under its other name, with the old key in it, so find that copy and delete it yourself.`;
    case "loose_permissions":
      return `Other users of this computer can read the saved key${file}. Save your key again here and Batonly makes it private.`;
    case "unreadable":
      return `Batonly couldn't read the saved key${file}.`;
    case "write_failed":
      return `Batonly couldn't save the key${file}. Nothing was changed.`;
    case "os_store":
      return "Batonly couldn't use your system's key store (Keychain, Credential Manager or Secret Service), where it keeps your key. If it's locked, unlock it, then try again.";
    case "invalid":
      return "OpenRouter doesn't recognise this key. Check that you copied all of it, or create a new one.";
    case "expired":
      return "This key has expired. Create a new one on OpenRouter.";
    case "not_management_key":
      return "This is an ordinary OpenRouter API key. Batonly needs a management key: it uses it to make a separate key with a spending limit for each task. Create one with the link above.";
    case "out_of_credit":
      return "OpenRouter says this account is out of credit. Add credit on openrouter.ai, then try again.";
    case "forbidden":
      return "OpenRouter refuses this key: it is switched off, or not allowed to do this. Check it on openrouter.ai, or create a new one.";
    case "other_account": {
      // Keys of tasks A pays for that still exist at OpenRouter. There is no way to save past this.
      const n = typeof p.running === "number" ? p.running : 0;
      const unseen = typeof p.unseen === "number" ? p.unseen : n;
      const what =
        unseen > 0 && unseen < n
          ? `This key can't see ${unseen} of the ${n} keys your running tasks use.`
          : "This key can't see the keys your running tasks use.";
      return `${what} Wait for those tasks to finish, or cancel them, then save it. That happens when the key is from another OpenRouter account or workspace, and also if you deleted a task's key on openrouter.ai yourself: Batonly can't tell the two apart, and treats that key as still in use until it expires. A task that has just ended keeps its key for a few minutes more.`;
    }
    case "running_unchecked":
      return "Batonly couldn't check whether this key can see the keys your running tasks use, so it wasn't saved. Try again in a moment. If it keeps happening, save the key once those tasks have finished and their keys have expired.";
    case "tasks_running":
      return "Tasks you're paying for are still running. Their keys need this management key to be closed. Remove it once they finish, or cancel them.";
    case "copy_left":
      return `The saved key${file} was a link to another file. The link is removed, but Batonly left the file it pointed to alone, and it may still hold your key: delete that file yourself.`;
    case "not_sent":
      return "The key wasn't sent anywhere, so it couldn't be checked.";
    case "simulated":
      return "With simulated peers, keys aren't checked with OpenRouter.";
    case "store_failed":
      return "Batonly couldn't read its list of running tasks, so it can't tell whether replacing the key is safe. Try again.";
    case "internal":
      return "Batonly ran into a problem of its own. Try again.";
    case "rate_limited":
      return "OpenRouter is busy right now. Wait a few seconds, then try again.";
    case "network":
      return "Couldn't reach OpenRouter. Check your internet connection, then try again.";
    case "provider":
      return `OpenRouter answered with an error${typeof p.status === "number" && p.status > 0 ? ` (HTTP ${p.status})` : ""}. Try again in a moment.`;
    case "open_failed":
      return `Couldn't open your browser. Go to ${typeof p.url === "string" ? p.url : "openrouter.ai"} yourself.`;
    default:
      return `Something went wrong (${error.code}).`;
  }
}

// An operation that fails after the sheet was closed (it had been running for a long time) has nowhere to
// show its result: it is handed to whoever listens here (the app's banner).
let lateFailure: ((error: IpcError) => void) | null = null;

/** Be told of AI billing operations that fail after their sheet closed. Returns how to stop listening. */
export function onLateBillingFailure(handler: (error: IpcError) => void): () => void {
  lateFailure = handler;
  return () => {
    if (lateFailure === handler) lateFailure = null;
  };
}

/** An AI billing operation failed with nobody watching. */
export function reportLateBillingFailure(error: IpcError): void {
  lateFailure?.(error);
}

/** Whether the check couldn't be made at all, so A may save the key unchecked. */
export function canSaveUnchecked(error: IpcError): boolean {
  return error.params.inconclusive === true;
}

/** What OpenRouter said about a key that works. */
export function keyCheckText(check: KeyCheck): string {
  const parts = [
    check.kind_unknown
      ? "OpenRouter accepts this key, but didn't say whether it is a management key. If sending a task you pay for fails, create a management key."
      : "This key works.",
  ];
  if (check.limit_remaining_usd && check.limit_usd) {
    parts.push(`${usd(check.limit_remaining_usd)} left of its ${usd(check.limit_usd)} limit.`);
  } else if (check.limit_usd) {
    parts.push(`Its limit is ${usd(check.limit_usd)}.`);
  } else {
    parts.push("It has no spending limit of its own; each task still gets its own limit.");
  }
  if (check.expires_at) {
    const day = check.expires_at.slice(0, 10);
    parts.push(`It expires on ${day}.`);
  }
  return parts.join(" ");
}

/** Always first: a task's limit at the provider is not a hard stop. */
export const FIRM_LIMIT_LEAD = "Batonly asks your AI provider to stop each task at about your limit. It isn't a hard stop.";

/** The lead where a spend cap was just named (the Send dialog): "your limit" there would be ambiguous. */
export const FIRM_LIMIT_LEAD_CAP = "Batonly asks your AI provider to stop the task at about that amount. It isn't a hard stop.";

/** The label of the link to the account's settings at OpenRouter, under the firm limit. */
export const FIRM_LIMIT_LINK = "Open your OpenRouter settings";

/** How often a workspace budget starts again, as OpenRouter names it. */
const BUDGET_RESETS: ReadonlyMap<string, string> = new Map([
  ["daily", " per day"],
  ["weekly", " per week"],
  ["monthly", " per month"],
]);

/**
 * What firmly limits what A can be charged at OpenRouter, from a key check. The hard bound is the prepaid balance,
 * as long as auto top-up is off: that is always asked for, unless it is known to be off. A workspace budget is a
 * further limit, not the firm one: how promptly OpenRouter enforces it is not confirmed. Most accounts can't set a
 * budget, so "none" is the usual case and not a problem. Without a check (null: none was made, as where the
 * limit per task is set or a send is composed) only what holds for every account is said. The one source of these
 * words wherever the app says what limits spending.
 */
export function firmLimitText(check: KeyCheck | null, lead: string = FIRM_LIMIT_LEAD): string {
  const budget = check?.workspace_budget;
  const parts = [lead];
  if (budget?.state === "set") {
    const amount = budget.limit_usd ? ` of ${usd(budget.limit_usd)}` : "";
    const every = (budget.reset && BUDGET_RESETS.get(budget.reset)) || "";
    parts.push(
      `The firm limit is your OpenRouter balance, as long as auto top-up is off. Your budget there${amount}${every} is a further limit.`,
    );
  } else if (budget?.state === "none") {
    parts.push(
      "The firm limit is what OpenRouter will actually charge: your balance, as long as auto top-up is off. You can also set a budget in your OpenRouter workspace.",
    );
  } else {
    parts.push("The firm limit is what OpenRouter will actually charge: your balance, as long as auto top-up is off.");
  }
  if (check?.auto_topup === true) {
    parts.push("Auto top-up is on, so your balance isn't a limit until you turn it off.");
  }
  if (check?.balance_usd) {
    parts.push(`Balance now: ${usd(check.balance_usd)}.`);
  }
  return parts.join(" ");
}
