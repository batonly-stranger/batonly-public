/**
 * The app's own sentences for why a task that runs tools on this computer
 * (Mode 3) failed or was refused: what happened and what to do. The backend
 * has none for some of these codes, and its others don't say which command
 * helps (ui-contract.md § 1, Codes, not words).
 */
import { ownCause } from "./failureWords";
import { quotedDevice } from "./format";
import { isolate } from "./resend";
import type { TaskView } from "./types";

/** Dee's link after the closing line of the three own-device sentences (C51; 16 Dec): it opens "Mark your own devices, in a terminal". */
export const OWN_DEVICE_LINK = "How to set it up";

/** Whether this reason's sentence (`mode3ReasonWords`) is one of the three that end with that link. */
export function hasOwnDeviceLink(reason: string | null): boolean {
  return reason === "mode3_mismatch" || reason === "mode3_not_own_device" || reason === "mode3_needs_own_device";
}

export function mode3ReasonWords(t: Pick<TaskView, "reason" | "reason_params" | "peer_name">): string | null {
  const q = quotedDevice(t.peer_name, "the other device");
  // The other device's name is its own word and is isolated; the fallback is ours. Dee, 15 Dec (C51): where the name
  // falls back to "the other device", a sentence that starts with it is capitalised.
  const named = q !== "the other device";
  const who = named ? isolate(q) : q;
  const forms = { who, Who: named ? who : "The other device" };
  switch (t.reason) {
    case "sandbox_unavailable":
      return `The sandbox for this task stopped working or couldn't be reached. Keep Batonly open and this computer awake, check that sharing is running on ${who}, then send it again.`;
    // The three Mode 3 refusals have Dee's words in the table (`failureWords.ts`): no command, no "sandbox", no "mode".
    case "mode3_mismatch":
    case "mode3_not_own_device":
      return ownCause(t.reason, forms);
    case "mode3_needs_own_device": {
      const missing = t.reason_params?.missing;
      return ownCause(t.reason, forms, typeof missing === "string" ? missing : null);
    }
    default:
      return null;
  }
}
