// Grant notices: a device whose re-issued grant offers more than A last saw
// (a way of running that A pays for, a higher or lifted maximum). They only
// inform: nothing here selects a way of paying or changes a limit (M2-01).
// One notice per device, until A dismisses it or sends to that device after
// seeing it. Tested in grantNotices.svelte.test.ts.

import { api } from "./api";
import { duration, isUsd, quotedName, usd } from "./format";
import type { AgentSummary, GrantChange, GrantNotice } from "./types";

// ---------- words ----------

/**
 * One change a device made for one agent. The agent's name is the other
 * side's: it comes quoted (`“Writer”`), and the page sets it apart, after
 * its own word "agent" (`GrantNoticeList`). `what` is a sentence of the
 * app's own that reads whole without the name, so no name can go on in the
 * app's voice.
 */
export interface NoticeLine {
  /** The agent's name, quoted; null when nothing of it can be shown ("an agent"). */
  agent: string | null;
  /** What changed, worded by the change itself. It speaks of paying only for a way of running that A pays for. */
  what: string;
  /**
   * Whether the change adds a way of running that A pays for, or widens
   * what A may spend in one (a spend maximum raised or lifted, or a
   * maximum this build can't name). Such lines are always shown in full;
   * the others (time and turn maximums) may be folded away.
   */
  pays: boolean;
}

const was = (from: string | null) => (from ? ` (it was ${from})` : "");

function capWords(c: GrantChange): { to: string | null; from: string | null } | null {
  const show =
    c.field === "spend_usd"
      ? (v: unknown) => (typeof v === "string" && isUsd(v) ? usd(v) : null)
      : c.field === "wall_clock_s"
        ? (v: unknown) => (typeof v === "number" && v >= 0 ? duration(v) : null)
        : c.field === "turns"
          ? (v: unknown) => (typeof v === "number" && v >= 0 ? `${v} ${v === 1 ? "turn" : "turns"}` : null)
          : null;
  return show ? { to: show(c.to), from: show(c.from) } : null;
}

/** What one change is, in the app's own words; null for a kind of change this build doesn't know. */
export function noticeLine(c: GrantChange, agent: string | null): NoticeLine | null {
  const line = (what: string, pays: boolean): NoticeLine => ({ agent, what, pays });
  switch (c.change) {
    case "mode2_added":
      return line("New: you can choose to pay for the AI yourself.", true);
    case "mode3_added":
      return line("New: it can run on this computer, where you pay for the AI.", true);
    case "cap_raised": {
      const w = capWords(c);
      // A maximum this build can't name may be the spend's: shown with those.
      if (!w) return line("A limit per task was raised.", true);
      switch (c.field) {
        case "spend_usd":
          return line(
            w.to
              ? `This device now allows a spend cap of up to ${w.to} a task${was(w.from)}.`
              : "This device now allows a higher spend cap.",
            true,
          );
        case "wall_clock_s":
          return line(w.to ? `Tasks may now run for up to ${w.to}${was(w.from)}.` : "The time limit was raised.", false);
        default:
          return line(w.to ? `Tasks may now take up to ${w.to}${was(w.from)}.` : "The turn limit was raised.", false);
      }
    }
    case "cap_lifted": {
      const w = capWords(c);
      if (!w) return line("A limit per task was removed.", true);
      switch (c.field) {
        case "spend_usd":
          return line(`This device no longer limits your spend cap${was(w.from)}.`, true);
        case "wall_clock_s":
          return line(`Tasks no longer have a time limit${was(w.from)}.`, false);
        default:
          return line(`Tasks no longer have a turn limit${was(w.from)}.`, false);
      }
    }
    default:
      return null;
  }
}

/**
 * What a notice says changed, one line per change, the lines about paying
 * first (in the order they came). Each agent is named as the app shows it
 * (its ID when it isn't in `agents`), quoted. Changes of a kind this build
 * doesn't know are left out; the notice then only says "more than before"
 * (`GrantNoticeList`).
 */
export function noticeLines(notice: GrantNotice, agents: Pick<AgentSummary, "key" | "name">[]): NoticeLine[] {
  const name = (agentId: string) => {
    const known = agents.find((a) => a.key === `${notice.device_id}/${agentId}`);
    return quotedName(known?.name) ?? quotedName(agentId);
  };
  const lines = notice.changes.flatMap((c) => noticeLine(c, name(c.agent_id)) ?? []);
  return [...lines.filter((l) => l.pays), ...lines.filter((l) => !l.pays)];
}

/** What the folded lines are, for the control that unfolds them: "2 other changes: time and turn limits". */
export function otherChangesLabel(n: number, alone: boolean): string {
  const changes = `${n} ${alone ? "" : "other "}${n === 1 ? "change" : "changes"}`;
  return `${changes}: time and turn limits`;
}

/**
 * Said under every notice: it changes nothing by itself. Who pays is
 * spoken of only under a notice with a line about paying (`paying`): under
 * one about time and turn limits alone there is no such choice to recall.
 */
export function noticeReassurance(paying: boolean): string {
  return paying
    ? "Nothing changes by itself: you still choose who pays, and set your own limit, each time you send."
    : "Nothing changes by itself: you still set your own limits each time you send.";
}

// ---------- the notices on screen ----------

/**
 * The grant notices the window shows, fetched again whenever they may have
 * changed (`status-updated`). Only the newest question's answer counts.
 */
export class GrantNotices {
  list = $state<GrantNotice[]>([]);
  #asked = 0;

  async refresh(): Promise<void> {
    const ask = ++this.#asked;
    try {
      const latest = await api.grantNotices();
      if (ask !== this.#asked) return;
      this.list = latest;
    } catch {
      // The ones on screen stay; the next change asks again.
    }
  }

  /**
   * A dismissed the notice of `deviceId` as shown, whose `since_ms` is
   * `shownMs`: gone from the screen at once, and for good once the back end
   * has it. Dismissed as shown: a notice that changed after it stays, whole,
   * and the list asked for below shows it again.
   */
  async dismiss(deviceId: string, shownMs: number): Promise<void> {
    this.list = this.list.filter((n) => n.device_id !== deviceId);
    try {
      await api.dismissGrantNotice(deviceId, shownMs);
    } catch {
      // Not dismissed after all: the list asked for below shows it again.
    }
    await this.refresh();
  }
}
