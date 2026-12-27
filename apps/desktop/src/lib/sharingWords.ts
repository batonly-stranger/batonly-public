/**
 * The app's own sentences for a task that ended because of the sharing, or
 * because the other computer never picked it up: what happened and what to
 * do (ui-contract.md § 1, Codes, not words).
 */
import { quotedDevice } from "./format";
import { isolate } from "./resend";
import type { TaskView } from "./types";

export function sharingReasonWords(t: Pick<TaskView, "reason" | "reason_params" | "peer_name">): string | null {
  const who = isolate(quotedDevice(t.peer_name, "the other device"));
  switch (t.reason) {
    case "grant_revoked":
      return `${who} stopped sharing with you, so this task ended. To use it again, ask them to share it with you again.`;
    case "grant_expired":
      return `What ${who} shared with you has expired. Ask them to share it again, then send again.`;
    case "grant_unknown":
      return `${who} has no current record of what it shared with you. Ask them to share it again, then send again.`;
    case "undelivered":
      // With a cause, this computer's outbox gave the request up: other words.
      if (t.reason_params?.cause !== undefined) return null;
      return `${who} didn't pick this up before the request expired, so it never saw it. Send it again once that computer is on and sharing.`;
    default:
      return null;
  }
}
