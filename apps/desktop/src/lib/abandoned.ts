// The app's own words for the A-local `send_abandoned` (U-22): a Mode 3
// request that MAY have reached the other device and was canceled there
// because it could not be confirmed. From the copy catalogue's
// `send_abandoned`; the notice in src-tauri/src/notices.rs says the same.
// Never says the request was not sent, never that it ran.
import { isolate } from "./resend";
import { quotedDevice } from "./format";
import type { ReasonParams } from "./types";

/** `cause` `refused` has its own sentence; `waited`, an unknown value or none gets the other. */
export function sendAbandonedWords(params: ReasonParams | null | undefined, peerName: string | null | undefined): string {
  // Named: `Device “X”'s computer`, isolated; unnamed: the catalogue's "A paired device" (as the notice says).
  const named = quotedDevice(peerName, "");
  const who = named ? `${isolate(named)}'s computer` : quotedDevice(null);
  if (params?.cause === "rotated") {
    const start = isolate(quotedDevice(peerName, "A paired device"));
    const again = isolate(quotedDevice(peerName, "a paired device"));
    return `This computer moved to a new device key before it could confirm this was sent, so it was given up here. ${who} may have received it. ${start} ends it once it accepts this computer's new safety words; if it does not, the task may still run there. Send it again as a new task once ${again} has re-checked this computer's new safety words.`;
  }
  if (params?.cause === "refused") {
    return `${who} kept refusing messages from this computer. The request may have arrived earlier, so it was canceled. Send it again later.`;
  }
  return `This couldn't be sent in time. ${who} may have received it, so it was canceled there. Send it again as a new task.`;
}

/**
 * The app's own words for an `undelivered` task whose `reason_params.cause` is `rotated` (#220, U-35): this
 * computer moved to a new device key before the relay took the request, so it was dropped here. Null for any
 * other reason or cause (the backend's words are used). Never says the other device saw or ran it.
 */
export function undeliveredRotatedWords(
  reason: string | null | undefined,
  params: ReasonParams | null | undefined,
  peerName: string | null | undefined,
): string | null {
  if (reason !== "undelivered" || params?.cause !== "rotated") return null;
  const who = isolate(quotedDevice(peerName, "a paired device"));
  return `This computer moved to a new device key before this was sent, so it was dropped. Send it again once ${who} has re-checked this computer's new safety words.`;
}
