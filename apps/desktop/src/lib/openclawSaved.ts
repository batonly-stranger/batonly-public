/**
 * #1351: the main window's line about the OpenClaw program a start of sharing uses on a Mac (the one set up, or the
 * one the sharing part finds), from its check now and whether sharing runs now. It says what a start does, never why
 * sharing stopped (the cause is not known here: a crash, an update), with "may not" when a check ran out of time. No
 * command, no path. `null` when there is nothing to say.
 */
import type { ConnectorState, SavedOpenclawState } from "./api";
import { sharingRemoved, sharingStopped } from "./hermesPick";

export interface OpenclawLine {
  text: string;
  /** A refusal (a start won't) rather than a warning. */
  refused: boolean;
}

export function openclawLine(saved: SavedOpenclawState | null | undefined, connector: ConnectorState | null): OpenclawLine | null {
  if (!saved?.openclaw || saved.problem === null || sharingRemoved(connector)) return null;
  const stopped = sharingStopped(connector);
  const refused = (off: string, on: string): OpenclawLine => ({
    text: stopped ? `Batonly won't start sharing: ${off}` : `${on}, so Batonly won't start sharing with it again.`,
    refused: true,
  });
  if (saved.refused) {
    switch (saved.problem) {
      case "program_missing":
        return refused(
          "the OpenClaw program set up for it is no longer there. Install the OpenClaw version named in the beta notes in the same place.",
          "The OpenClaw program set up for sharing is no longer there",
        );
      case "node_missing":
        return refused(
          "the Node.js that OpenClaw was set up to run on is no longer there. Install Node.js again in the same place.",
          "The Node.js that OpenClaw was set up to run on is no longer there",
        );
      case "anyone_can_change":
        return refused(
          "anyone using this computer can change the OpenClaw program, the Node.js it runs on, or one of their folders.",
          "Anyone using this computer can change the OpenClaw program, the Node.js it runs on, or one of their folders",
        );
      case "other_account":
        return refused(
          "the OpenClaw program, the Node.js it runs on, or one of their folders belongs to another account on this computer.",
          "The OpenClaw program, the Node.js it runs on, or one of their folders belongs to another account on this computer",
        );
      case "check_unfinished":
        return {
          text: stopped
            ? "Batonly may not start sharing: it couldn't finish checking the OpenClaw program in time. This can happen when the computer is very busy."
            : "Batonly couldn't finish checking the OpenClaw program in time, so it may not start sharing with it again. This can happen when the computer is very busy.",
          refused: true,
        };
      default:
        return refused(
          "it can't tell who else can change the OpenClaw program or what it runs.",
          "Batonly can't tell who else can change the OpenClaw program or what it runs",
        );
    }
  }
  switch (saved.problem) {
    case "group_can_change":
      return {
        text: "Another account on this computer may be able to change the OpenClaw program or the Node.js it runs on. From a later version, Batonly won't start sharing while that is so.",
        refused: false,
      };
    case "check_unfinished":
      return {
        text: "Batonly couldn't finish checking the OpenClaw program in time. This can happen when the computer is very busy. From a later version, Batonly may not start sharing when this happens.",
        refused: false,
      };
    default:
      return {
        text: "Batonly can't tell who else can change the OpenClaw program or what it runs. From a later version, Batonly won't start sharing while that is so.",
        refused: false,
      };
  }
}
