import { describe, expect, it } from "vitest";
import {
  SHARE_BUTTON,
  agentsFrom,
  deviceShareLine,
  pairDialogWords,
} from "./pairingWords";
import type { AgentSummary, PeerView } from "./types";

// #1341: which pairing leads to a shared agent. Every line from the state now: the agents and devices as last read
// (null: not read yet, or the last read failed) and whether the sharing screen can be opened here.

const A = "devA".padEnd(43, "a");
const A2 = "devX".padEnd(43, "x"); // a second device with A's name
const B = "devB".padEnd(43, "b");
const OLD = "devO".padEnd(43, "o");

const peer = (device_id: string, name: string | null, over: Partial<PeerView> = {}): PeerView => ({
  device_id,
  name,
  relay_host: "relay.example",
  paired_at: "2026-12-09T14:46:39Z",
  safety_code: "one two three four five six",
  status: "paired",
  key_invalid: false,
  ...over,
});
const agent = (device: string, id: string, over: Partial<AgentSummary> = {}): AgentSummary =>
  ({ key: `${device}/${id}`, peer_name: "x", agent_id: id, name: id, unverified: false, ...over }) as AgentSummary;


// The agents as the app may hold them.
const AGENTS: Record<string, AgentSummary[] | null> = {
  "not read or read failed": null,
  "read, none": [],
  "read, one from A": [agent(A, "hermes")],
  "read, two from A": [agent(A, "hermes"), agent(A, "writer")],
  "read, one each from A and B": [agent(A, "hermes"), agent(B, "writer")],
  "read, one from A, unverified": [agent(A, "hermes", { unverified: true })],
};
const BANNED = /\binstall|\bservice|connector|identity|pairing record|batonly (pair|connector|grant)|`/i;

describe("the Devices list line, over every agents state", () => {
  const rows: [string, PeerView, Record<string, string | null>][] = [
    [
      "A, paired",
      peer(A, "my-pc"),
      {
        "not read or read failed": null,
        "read, none": "Shares no agent with you now",
        "read, one from A": "Shares 1 agent with you",
        "read, two from A": "Shares 2 agents with you",
        "read, one each from A and B": "Shares 1 agent with you",
        "read, one from A, unverified": "Shares 1 agent with you",
      },
    ],
    [
      "A2, same name as A, paired",
      peer(A2, "my-pc"),
      {
        "not read or read failed": null,
        "read, none": "Shares no agent with you now",
        "read, one from A": "Shares no agent with you now",
        "read, two from A": "Shares no agent with you now",
        "read, one each from A and B": "Shares no agent with you now",
        "read, one from A, unverified": "Shares no agent with you now",
      },
    ],
    [
      "A under a new key not confirmed yet (agents under the old ID)",
      peer(OLD, "my-pc", { status: "safety_code_changed", replaces: A }),
      {
        "not read or read failed": null,
        "read, none": "Shares no agent with you now",
        "read, one from A": "Shares 1 agent with you",
        "read, two from A": "Shares 2 agents with you",
        "read, one each from A and B": "Shares 1 agent with you",
        "read, one from A, unverified": "Shares 1 agent with you",
      },
    ],
    [
      "A, unverified",
      peer(A, "my-pc", { status: "unverified" }),
      {
        "not read or read failed": null,
        "read, none": "Shares no agent with you now",
        "read, one from A": "Shares 1 agent with you",
        "read, two from A": "Shares 2 agents with you",
        "read, one each from A and B": "Shares 1 agent with you",
        "read, one from A, unverified": "Shares 1 agent with you",
      },
    ],
    [
      "A, paired, its key can't be used (its agents are left out whether it shares or not)",
      peer(A, "my-pc", { key_invalid: true }),
      Object.fromEntries(Object.keys(AGENTS).map((k) => [k, null])),
    ],
    ...(["unpaired_by_peer", "unpair_unconfirmed"] as const).map(
      (status): [string, PeerView, Record<string, string | null>] => [
        `A, ${status} (a notice, not a pair)`,
        peer(A, "my-pc", { status }),
        Object.fromEntries(Object.keys(AGENTS).map((k) => [k, null])),
      ],
    ),
  ];
  for (const [rn, p, want] of rows) {
    for (const [an, agents] of Object.entries(AGENTS)) {
      it(`${rn}; agents ${an}`, () => {
        const line = deviceShareLine(p, agents);
        expect(line).toBe(want[an]);
        if (line) expect(line).not.toMatch(BANNED);
      });
    }
  }

  it("two devices with one name read apart when one of them shares", () => {
    const agents = [agent(A, "hermes")];
    expect(deviceShareLine(peer(A, "my-pc"), agents)).not.toBe(deviceShareLine(peer(A2, "my-pc"), agents));
  });

  it("matches the whole device ID, never a prefix of another", () => {
    expect(agentsFrom(peer("dev", "x"), [agent("device", "a"), agent("dev2", "b")])).toBe(0);
    expect(agentsFrom(peer("dev", "x", { replaces: "" }), [agent("", "a")])).toBe(0);
  });
});

describe("the pair dialog, with and without the sharing screen", () => {
  for (const canShare of [true, false]) {
    it(`sharing screen ${canShare ? "available" : "not available"}`, () => {
      const w = pairDialogWords(canShare);
      expect(w.intro).toBe(
        "Pairing lets this computer use an agent that another computer shares with you. Usually the link comes from that computer's sharing screen.",
      );
      expect(w.joinHint).toBe("Paste the link the other computer made.");
      expect(w.showHint).toBe("For the other computer to open. It works once, for 15 minutes.");
      expect(w.linkStep).toBe("Open this link in Batonly on the other computer.");
      expect(w.showWarn).toBe(
        canShare
          ? "A link from here doesn't let the other computer use an agent. To share an agent, use “Share an agent” from this computer."
          : "A link from here doesn't let the other computer use an agent.",
      );
      // The button, and the words that name it, only where the sharing screen can be opened.
      expect(w.shareButton).toBe(canShare ? SHARE_BUTTON : null);
      expect(w.showWarn.includes("“Share an agent”")).toBe(canShare);
      for (const l of Object.values(w)) if (l) expect(l).not.toMatch(BANNED);
    });
  }
});
