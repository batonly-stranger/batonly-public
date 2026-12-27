// The words for this computer's own key change (U-35, #220; ui-contract.md § 2.9.3): Settings → "Change this
// computer's key". Pure helpers, tested in ownRotation.test.ts. The sentences that name a device compose the
// device as `Device “name” (short ID)`, isolated; a name is the other device's word and is never trusted. What
// the system dialogs say (start, stop waiting) is composed in src-tauri/src/own_rotation.rs.
import { asIpcError } from "./billing";
import { confirmRefusal, quotedDevice, shortId } from "./format";
import { isolate } from "./resend";
import type { OldKeyNotice, Rotation, RotationPeer, RotationState, RotationStep } from "./types";

/** The device as a sentence names it, with its ID so two devices of one name can be told apart. */
export function deviceText(name: string | null | undefined, id: string): string {
  const n = quotedDevice(name, "A paired device");
  return `${isolate(n)} (${shortId(id)})`;
}

/** Whether a new rotation can be started: none, or one that is finished (kept to show who re-checked). */
export function canStart(r: Rotation | null): boolean {
  return r === null || r.step === "done";
}

/** Whether "Try again" makes sense: under way, or finished with devices still to take the key. */
export function canResume(r: Rotation | null): boolean {
  if (r === null) return false;
  if (r.step !== "done" || r.reconnect) return true;
  return r.peers.some((p) => !p.applied && !p.rechecked && p.status !== "excluded" && p.status !== "unpaired");
}

/** One line for where the rotation is. */
export function stepLine(r: Rotation): string {
  const step: RotationStep = r.step;
  switch (step) {
    case "register":
    case "allow":
    case "queue":
      return "Getting the key change ready. Try again if it stops.";
    case "held":
      return "The key change is on hold: a device's pairing record can't be read. Fix it, unpair that device, or stop waiting for it.";
    case "waiting":
      return "Waiting for the server to take the change for some devices. It is sent again with a growing pause; you can try again now.";
    case "ready":
      return "Every device was sent the change. Try again to finish the switch.";
    case "done":
      return r.reconnect
        ? "This computer has its new key, but checking which devices took it didn't finish. Try again."
        : "This computer has its new key. Each paired device takes it in its own time.";
    default:
      return "The key change is under way.";
  }
}

/** What a device shows: its state in the rotation, in words, never as a failure when the relay didn't take it yet. */
export function peerStatusLine(p: RotationPeer, step: RotationStep): string {
  const who = deviceText(p.name, p.device_id);
  if (p.status === "excluded") return `${who}: you stopped waiting for it.`;
  if (p.status === "unpaired") return `${who}: you unpaired it during the key change.`;
  if (p.status === "held") {
    const why =
      p.pin === "mismatched"
        ? "its pairing record names another device"
        : p.pin === "missing"
          ? "its pairing record is gone"
          : "its pairing record can't be read";
    return `${who}: on hold, ${why}.`;
  }
  if (step === "done") {
    if (p.rechecked) return `${who}: re-checked this computer's new key.`;
    if (p.applied) return `${who}: has the new key. Waiting for it to re-check.`;
    return `${who}: waiting for it to take the new key, then to re-check it.`;
  }
  if (p.expired) return `${who}: the message ran out of time before the server took it. Stop waiting for it, or unpair it.`;
  if (p.status === "accepted") return `${who}: the server took the change.`;
  if (p.status === "waiting_for_relay") {
    return p.old_id_refused_unknown
      ? `${who}: the server didn't take the change yet. That is not an error; it is sent again.`
      : `${who}: waiting for the server to take the change.`;
  }
  return `${who}: getting ready.`;
}

/** The advice for a device that may still trust the old key. */
export function stillTrustsLine(p: RotationPeer): string {
  const who = deviceText(p.name, p.device_id);
  return `${who} may still trust this computer's old key: whoever has that key could still reach it as this computer. Remove this computer on ${who}.`;
}

/** An old-key notice, until the user dismisses it. */
export function noticeLine(n: OldKeyNotice): string {
  const who = deviceText(n.name, n.device_id);
  if (n.why === "unpaired") {
    return `${who} was unpaired while this computer changed its key. It may still list this computer. If it does, remove this computer there.`;
  }
  return `${who} may still trust this computer's old key: whoever has that key could still reach it as this computer. Remove this computer on ${who}.`;
}

/** What dismissing a notice does and doesn't do. */
export const DISMISS_NOTE =
  "Dismissing only hides this note here. It changes nothing on that device, and you can show it again.";

/** What a key change does not do, said before it is started. */
export const NOT_DOES =
  "A new key does not undo anything a copy of the old key already read, and it does not help while whatever copied the key is still on this computer.";

/** What the user must know once the switch is made. */
export function doneLines(r: Rotation): string[] {
  const lines = [
    `This computer's key was replaced. Its new device ID is ${shortId(r.new_device_id)} (it was ${shortId(r.old_device_id)}).`,
    "Messages that were waiting to be sent, and open tasks to your paired devices, ended. Send them again after each device has re-checked the new safety words with this computer.",
  ];
  if (r.peers.length === 0) lines.unshift("No device was paired, so none had to take the change.");
  else lines.push("Each paired device must re-check the safety words with this computer before it trusts it again: both of you present, or on a call.");
  return lines;
}

/** The lines the Devices window shows while a key change is unfinished or a device may still trust the old key. */
export function keyChangeNotices(s: RotationState | null): string[] {
  if (s === null) return [];
  const lines: string[] = [];
  if (s.rotation !== null && s.rotation.step !== "done") {
    lines.push("You started changing this computer's key and didn't finish it. Open Settings to finish it.");
  }
  if (s.notices.some((n) => !n.dismissed)) lines.push("A device may still trust this computer's old key. Open Settings.");
  return lines;
}

/** Whether a key change can be started now, and if not, why (a plain line). */
export function startBlocked(deviceCount: number | null, lookFailed: boolean): string | null {
  if (lookFailed) return "Batonly isn't ready to change this computer's key right now. Try again in a moment.";
  if (deviceCount === 0) return "No device is paired, so there is nobody to tell about a new key. Pair with a device first.";
  return null;
}

/** The words for a failed rotation call, from whatever was thrown. */
export function rotationFailure(e: unknown): string {
  const { code, params } = asIpcError(e);
  const refusal = confirmRefusal(code);
  if (code === "not_confirmed") return "Not confirmed, so nothing was changed.";
  if (refusal !== null) return refusal;
  switch (code) {
    case "rotation_under_way":
      return "A key change is already under way. Try again to carry it on.";
    case "no_rotation":
      return "No key change is under way.";
    case "not_discardable":
      return "The change was already sent to a device, so it can't be thrown away. It only goes forward.";
    case "not_waiting":
      return "The key change isn't waiting for that device any more.";
    case "not_a_rotation_peer":
      return "That device is not part of this key change.";
    case "plan_changed":
      return "Your paired devices changed while you were deciding, so nothing was changed. Look at the list and try again.";
    case "no_paired_device":
      return "No device is paired, so there is nobody to tell about a new key. Pair with a device first.";
    case "terms_not_accepted":
      return "Accept the beta terms first, then try again.";
    case "relay_unknown":
      return "Batonly doesn't know which server this computer's devices use, so nothing was changed. Pair with a device first.";
    case "relay_unreachable":
      return "Couldn't reach the server. What was done is kept; try again.";
    case "rotation_timeout":
      return "The key change didn't get further in time. What was done is kept; try again.";
    case "rotation_clock_behind":
      return typeof params.until === "string" || typeof params.until === "number"
        ? "This computer's clock is behind. Check the date and time, or wait until the clock passes the newest time Batonly has recorded, then try again."
        : "This computer's clock is behind. Check the date and time, then try again.";
    case "rotation_clock_ahead":
      return "This computer's clock is more than 5 minutes ahead of the server's. Check the date and time, then try again.";
    case "rotation_too_large":
      return "This computer's key store can't hold the result. Try again later.";
    case "rotation_cleanup":
      return "The last key change is still being cleaned up. Try again in a moment.";
    case "rotation_pairing_running":
      return "A pairing is running on this computer. Finish it, then try again.";
    case "rotation_other_relay":
      return "A paired device uses a different server, so the key change was not started. Nothing was changed.";
    case "busy":
    case "worker_busy":
      return "Batonly is busy with another change. Try again in a moment.";
    default:
      return "Batonly couldn't do that. Nothing was changed that it knows of; look at the status and try again.";
  }
}

/** Whether a failed call may have changed the rotation, so the status must be read again. */
export function mayHaveChanged(e: unknown): boolean {
  const { code } = asIpcError(e);
  return !["not_confirmed", "confirm_too_fast", "dialog_open", "confirm_wait", "confirm_timed_out"].includes(code);
}
