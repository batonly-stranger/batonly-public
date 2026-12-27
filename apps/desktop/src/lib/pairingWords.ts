// Which pairing leads to a shared agent (#1341, a stopgap until #1314). Words only: nothing about pairing changes.
//
// A computer that shares with the app is two devices with one name: its app, and the part that shares. Only the part
// that shares can give a device access to an agent; it pairs on the app's sharing screen, or from the command line for
// someone who shares without the app (it makes the link, or joins one made here). Pairing sends nothing that tells the two apart, so this computer knows one
// thing only: a paired device shares an agent with it when one of the agents it lists came from that device. A device
// that shares none may be the other computer's app, or a sharing part whose owner hasn't chosen what to share; nothing
// here guesses which.
//
// Every line is derived from the state now (the pattern of approvalsWindow.ts): the agents and devices as last read,
// and whether the sharing screen can be opened here. While the agents or the devices are not read, or the last read
// failed, no line says "no agent" or "no device". Tested in pairingWords.test.ts.

import type { AgentSummary, PeerView } from "./types";

/** The button that opens the sharing screen; its name, as the main window's own button. */
export const SHARE_BUTTON = "Share an agent from this computer";

/** The pair dialog's lines that say what the pairing is for. */
export interface PairDialogWords {
  /** Under the heading, always. */
  intro: string;
  /** The hint under "I have a link". */
  joinHint: string;
  /** The hint under "Make a link". */
  showHint: string;
  /** Under "Make a link" when it is chosen, and beside the link once it is shown: before it is sent. */
  showWarn: string;
  /** The button that opens the sharing screen instead, or null where that screen can't be opened. */
  shareButton: string | null;
  /** The line over the link once it is shown. */
  linkStep: string;
}

/**
 * The pair dialog. `canShare`: the sharing screen can be opened on this computer (the main window shows its button).
 *
 * A link made here pairs this computer's app, which never shares an agent, so it never lets the other computer use an
 * agent from this one. Someone who shares from the command line can still join it and then share with this computer:
 * so the link "usually", not always, comes from the other computer's sharing screen.
 */
export function pairDialogWords(canShare: boolean): PairDialogWords {
  return {
    intro:
      "Pairing lets this computer use an agent that another computer shares with you. Usually the link comes from that computer's sharing screen.",
    joinHint: "Paste the link the other computer made.",
    showHint: "For the other computer to open. It works once, for 15 minutes.",
    showWarn: canShare
      ? "A link from here doesn't let the other computer use an agent. To share an agent, use “Share an agent” from this computer."
      : "A link from here doesn't let the other computer use an agent.",
    shareButton: canShare ? SHARE_BUTTON : null,
    linkStep: "Open this link in Batonly on the other computer.",
  };
}

/** A pair that is in place (not a notice that it ended). */
export function isPaired(p: PeerView): boolean {
  return p.status === "paired" || p.status === "unverified" || p.status === "safety_code_changed";
}

/**
 * How many listed agents came from this device: an agent's key is `<device id>/<agent id>`, and after a key change
 * that isn't confirmed yet its agents are still under the old ID (`replaces`). An agent shown as unverified, or whose
 * computer is offline, still counts: the app still lists it.
 */
export function agentsFrom(p: PeerView, agents: readonly AgentSummary[]): number {
  const ids = [p.device_id, p.replaces].filter((id): id is string => typeof id === "string" && id !== "");
  return agents.filter((a) => ids.some((id) => a.key.startsWith(`${id}/`))).length;
}

/**
 * The line under a device in the Devices list, or null: for a pair in place, and only once the agents are read
 * (`agents` null: not read yet, or the last read failed). None for a device whose key can't be used: its agents are
 * left out of the list whether it shares or not, and its row already says it needs pairing again.
 */
export function deviceShareLine(p: PeerView, agents: readonly AgentSummary[] | null): string | null {
  if (agents === null || !isPaired(p) || p.key_invalid) return null;
  const n = agentsFrom(p, agents);
  if (n === 0) return "Shares no agent with you now";
  return `Shares ${n} agent${n === 1 ? "" : "s"} with you`;
}
