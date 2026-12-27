// "Agent became shared" notices (#425, #651): an agent that kept a separate
// copy of A's conversations now runs as one shared agent, so the earlier
// conversations are no longer in a copy of A's own. What the notice and the
// follow-up hint say is the sharer's claim, never Batonly's promise
// (ui-contract.md § 2.3 and § 2.5.8; instances.md § 10.3). Tested in
// agentNotices.svelte.test.ts.

import { api } from "./api";
import { isolate } from "./resend";
import { quotedAgent, quotedDevice } from "./format";
import type { AgentNotice, AgentSummary, PeerView } from "./types";

/** The one code this build knows; an open set, so any other is left out. */
export const BECAME_SHARED = "agent_became_shared";

/** One notice as the window shows it. */
export interface AgentNoticeView {
  /** Unique across the list, whatever characters the IDs hold. */
  id: string;
  deviceId: string;
  agentId: string;
  code: string;
  /** The sharer, quoted and isolated; never a raw name; null with none to show (the words then say "a paired device"). */
  peer: string | null;
  /** The agent, quoted and isolated; null with none to show. */
  agent: string | null;
}

/** The sharer where a sentence starts: "Device “Sam”", or "A paired device" with no name to show. */
export const peerAtStart = (peer: string | null): string => peer ?? "A paired device";
/** The sharer inside a sentence: "Device “Sam”", or "a paired device". */
export const peerInside = (peer: string | null): string => peer ?? "a paired device";
/** The agent as the sentence names it: "Agent “Research”", or "one of its agents" with no name to show. */
export const agentInside = (agent: string | null): string => agent ?? "one of its agents";

/**
 * The words of an `agent_became_shared` notice. `peer` and `agent` are the
 * other side's names, already quoted and isolated, or null when there is
 * none to show. It says what the sharer says, and that Batonly can't check
 * it. It claims no fresh start: a card that stops saying `per_requester`
 * counts as a flip too, and then nothing says what the agent now holds.
 */
export function becameSharedText(peer: string | null, agent: string | null): string {
  return `${peerAtStart(peer)} says ${agentInside(agent)} is now shared with other people. It no longer uses this agent's copy of your conversations; other people using it may see what you send it from now on.`;
}

/** Said under every such notice. */
export function becameSharedMore(peer: string | null): string {
  return `That is what ${peerInside(peer)} says; Batonly can't check it. ${peerAtStart(peer)} could always see what you send. Don't send this agent anything you want kept to yourself.`;
}

/**
 * Beside a follow-up whose task carries `actions.follow_up_starts_fresh`:
 * the sharer's agent has a different copy of A's conversations than when
 * the conversation began (it became shared, went back, or the copy is new).
 */
export function startsFreshHint(peer: string): string {
  return `A follow-up here starts a new conversation: ${peer} says it changed this agent's copy of your conversations and that the agent won't remember this one. Say again anything it needs to know.`;
}

/** A quoted name, isolated; null when `quoted` is empty (no name to show). */
const namedOrNull = (quoted: string): string | null => (quoted ? isolate(quoted) : null);

const text = (v: unknown): v is string => typeof v === "string" && v.length > 0;

/**
 * The notices to show: the codes this build knows, with both IDs; one per
 * agent (the latest, by `at`, since a sharer flipping back and forth gets
 * one); oldest first. The agent is named as the app lists it (matched by
 * `key` = `<device_id>/<agent_id>`), else "an agent"; the sharer by the
 * agent's own entry, else the device list, else "A paired device".
 */
export function noticeViews(
  notices: AgentNotice[] | null | undefined,
  agents: Pick<AgentSummary, "key" | "name" | "peer_name">[],
  peers: Pick<PeerView, "device_id" | "name">[] = [],
): AgentNoticeView[] {
  const latest = new Map<string, AgentNotice>();
  for (const n of Array.isArray(notices) ? notices : []) {
    if (!n || n.code !== BECAME_SHARED || !n.params) continue;
    const { device_id: d, agent_id: a } = n.params;
    if (!text(d) || !text(a)) continue;
    const k = JSON.stringify([d, a]);
    const had = latest.get(k);
    if (!had || String(n.at) >= String(had.at)) latest.set(k, n);
  }
  return [...latest.values()]
    .sort((x, y) => String(x.at).localeCompare(String(y.at)))
    .map((n) => {
      const deviceId = n.params.device_id as string;
      const agentId = n.params.agent_id as string;
      const known = agents.find((g) => g.key === `${deviceId}/${agentId}`);
      const sharer = known?.peer_name ?? peers.find((p) => p.device_id === deviceId)?.name;
      return {
        id: JSON.stringify([deviceId, agentId, n.code]),
        deviceId,
        agentId,
        code: n.code,
        peer: namedOrNull(quotedDevice(sharer, "")),
        agent: namedOrNull(quotedAgent(known?.name, "")),
      };
    });
}

/** The notices the window holds, fetched again whenever agents may have changed (`agents-updated`). */
export class AgentNotices {
  list = $state<AgentNotice[]>([]);
  #asked = 0;

  async refresh(): Promise<void> {
    const ask = ++this.#asked;
    try {
      const latest = await api.agentNotices();
      if (ask !== this.#asked) return;
      this.list = Array.isArray(latest) ? latest : [];
    } catch {
      // The ones on screen stay; the next change asks again.
    }
  }

  /** Gone from the screen at once, and for good once the back end has it; if not, the list asked for below shows it again. */
  async dismiss(deviceId: string, agentId: string, code: string): Promise<void> {
    // A list asked for before this is out of date: its reply must not bring the notice back.
    this.#asked++;
    this.list = this.list.filter(
      (n) => !(n.code === code && n.params?.device_id === deviceId && n.params?.agent_id === agentId),
    );
    try {
      await api.dismissAgentNotice(deviceId, agentId, code);
    } catch {
      // Not dismissed after all.
    }
    await this.refresh();
  }
}
