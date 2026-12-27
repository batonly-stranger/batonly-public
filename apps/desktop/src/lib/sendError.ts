import { isUsd } from "./format";
import { overCeilingText } from "./keyLimits";
import { starterRefusalWords } from "./starter";
import type { IpcError } from "./types";

function coded(err: unknown): IpcError | null {
  return typeof err === "object" && err !== null && typeof (err as IpcError).code === "string"
    ? (err as IpcError)
    : null;
}

/**
 * A's own limit, from a send refused for a spend above it
 * (`spend_over_ceiling {field, value, limit}`); null for any other error,
 * or when the limit isn't an amount.
 */
export function ceilingFromError(err: unknown): string | null {
  const e = coded(err);
  if (e?.code !== "spend_over_ceiling") return null;
  const limit = (e.params as Record<string, unknown> | undefined)?.limit;
  return typeof limit === "string" && isUsd(limit) ? limit.trim() : null;
}

/** The file a coded send error names (`params.name`), or "A file". */
function fileName(e: IpcError): string {
  const name = (e.params as Record<string, unknown> | undefined)?.name;
  return typeof name === "string" && name !== "" ? name : "A file";
}

/**
 * The words for a failed `send_task` (or a follow-up through it). Most of
 * its errors are still English strings from the backend, shown as they are;
 * a few are `{code, params}` (ui-contract § 0.3), worded here. An unknown
 * code is named rather than shown as "[object Object]"; `failed` is what
 * it is called then ("Couldn't send", or another verb for an answer, a cancel).
 */
export function sendErrorText(err: unknown, peerName?: string | null, failed = "Couldn't send"): string {
  if (typeof err === "string") return err;
  const e = coded(err);
  if (e) {
    switch (e.code) {
      case "ceiling_unreadable":
        return "Your spending limit couldn't be read. Set it again in AI billing.";
      case "spend_cap_missing":
        return "Set how much this task may spend.";
      case "spend_over_ceiling":
        return overCeilingText(ceilingFromError(err));
      case "starter_used_up":
      case "starter_unavailable":
        // The free tasks were used up (or paused) since the list was read: named for the other person.
        return starterRefusalWords(e.code, peerName) ?? `${failed}: ${e.code}`;
      case "file_not_picked":
        return `${fileName(e)} wasn't picked in the file dialog.`;
      case "restore_on_follow_up":
        return "An earlier task's files can't be attached to a follow-up.";
      case "restore_in_use":
        return "These files are already being sent.";
      case "file_missing":
        return `${fileName(e)} is no longer where it was. Attach it again.`;
      case "file_changed":
        return `${fileName(e)} changed since it was sent. Attach it again.`;
      case "file_linked":
        return `${fileName(e)} has another name on this disk (a hard link). Attach it again.`;
      case "plain_chat_not_allowed":
        return "The owner doesn't take plain questions for this agent. Choose a skill and send again.";
      default:
        return `${failed}: ${e.code}`;
    }
  }
  if (err instanceof Error) return err.message;
  return String(err);
}
