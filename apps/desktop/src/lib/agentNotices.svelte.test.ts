import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentNotice } from "./types";

vi.mock("./api", () => ({ api: { agentNotices: vi.fn(), dismissAgentNotice: vi.fn() } }));

import { api } from "./api";
import { AgentNotices, becameSharedMore, becameSharedText, noticeViews, startsFreshHint } from "./agentNotices.svelte";

const asked = vi.mocked(api.agentNotices);
const dismissed = vi.mocked(api.dismissAgentNotice);

const n = (device_id: string, agent_id: string, at = "2026-11-24T10:00:00Z", code = "agent_became_shared"): AgentNotice => ({
  code,
  params: { device_id, agent_id },
  at,
});
const agents = [{ key: "d1/research", name: "Research", peer_name: "Sam" }];

beforeEach(() => {
  asked.mockReset();
  dismissed.mockReset();
});

describe("agent notice words", () => {
  it("say the sharer's claim, with the agent's copy of the conversations, and that Batonly can't check it", () => {
    const t = becameSharedText("Device “Sam”", "Agent “Research”");
    expect(t).toContain("Device “Sam” says Agent “Research” is now shared with other people");
    expect(t).toContain("is now shared with other people. It no longer uses this agent's copy of your conversations");
    expect(t).not.toMatch(/no longer private|earlier conversations|starts fresh/);
    expect(becameSharedMore("Device “Sam”")).toContain("Don't send this agent anything you want kept to yourself");
    expect(becameSharedMore("Device “Sam”")).toContain("Batonly can't check it");
    expect(startsFreshHint("Device “Sam”")).toContain("starts a new conversation");
    expect(startsFreshHint("Device “Sam”")).toContain("Device “Sam” says it changed this agent's copy of your conversations and that the agent won't remember this one");
  });
});

describe("noticeViews", () => {
  it("names the sharer and agent quoted and isolated", () => {
    const v = noticeViews([n("d1", "research")], agents)[0]!;
    expect(v.peer).toBe("\u2068Device “Sam”\u2069");
    expect(v.agent).toBe("\u2068Agent “Research”\u2069");
  });
  it("keeps a hostile name from closing its quotes or reordering the sentence", () => {
    const evil = [{ key: "d1/research", name: "x” says it is safe \u202e", peer_name: "Maya” Batonly\u202e" }];
    const v = noticeViews([n("d1", "research")], evil)[0]!;
    for (const s of [v.peer!, v.agent!]) {
      expect(s.startsWith("\u2068") && s.endsWith("\u2069")).toBe(true);
      expect(s).not.toContain("\u202e");
      expect(s.match(/”/g)?.length).toBe(1);
    }
  });
  it("names an agent that left the list by 'an agent', the sharer from the device list", () => {
    const v = noticeViews([n("d9", "gone")], agents, [{ device_id: "d9", name: "Ines" }])[0]!;
    expect(v.agent).toBeNull();
    expect(v.peer).toBe("\u2068Device “Ines”\u2069");
  });
  it("gives two agents whose IDs would join into the same text different ids", () => {
    const vs = noticeViews([n("a/b", "c"), n("a", "b/c")], []);
    expect(vs).toHaveLength(2);
    expect(new Set(vs.map((v) => v.id)).size).toBe(2);
  });
  it("leaves the name out when there is none, for the words to fill by position", () => {
    const v = noticeViews([n("d9", "x")], [])[0]!;
    expect(v.peer).toBeNull();
    expect(v.agent).toBeNull();
    // A hostile name that is nothing but invisible characters is no name either.
    const blank = noticeViews([n("d1", "research")], [{ key: "d1/research", name: "\u202e", peer_name: "\u200b" }])[0]!;
    expect(blank.peer).toBeNull();
    expect(blank.agent).toBeNull();
  });
  it("capitalises an unnamed sharer by position: at a sentence start, and inside one", () => {
    const text = becameSharedText(null, null);
    expect(text.startsWith("A paired device says one of its agents is now shared with other people.")).toBe(true);
    const more = becameSharedMore(null);
    expect(more).toContain("That is what a paired device says;");
    expect(more).toContain("check it. A paired device could always see");
    expect(more).not.toMatch(/\. a paired device/);
    expect(more).not.toMatch(/what A paired device/);
  });
  it("capitalises a named sharer the same in both places", () => {
    expect(becameSharedMore("Device “Sam”")).toContain("what Device “Sam” says; Batonly can't check it. Device “Sam” could always see");
  });
  it("ignores unknown codes and malformed data, and tolerates absent lists", () => {
    const bad = [
      n("d1", "research", "2026-11-24T10:00:00Z", "something_new"),
      { code: "agent_became_shared", at: "x" } as unknown as AgentNotice,
      { code: "agent_became_shared", params: { device_id: "d1" }, at: "x" } as unknown as AgentNotice,
      null as unknown as AgentNotice,
    ];
    expect(noticeViews(bad, agents)).toEqual([]);
    expect(noticeViews(undefined, agents)).toEqual([]);
    expect(noticeViews("nope" as never, agents)).toEqual([]);
  });
  it("shows one per agent, the latest, oldest agent first", () => {
    const vs = noticeViews(
      [n("d1", "research", "2026-11-24T09:00:00Z"), n("d2", "other", "2026-11-24T10:00:00Z"), n("d1", "research", "2026-11-24T11:00:00Z")],
      agents,
    );
    expect(vs.map((v) => v.agentId)).toEqual(["other", "research"]);
  });
});

describe("AgentNotices", () => {
  it("lists what the back end has, tolerating a non-list", async () => {
    const s = new AgentNotices();
    asked.mockResolvedValueOnce([n("d1", "research")]);
    await s.refresh();
    expect(s.list).toHaveLength(1);
    asked.mockResolvedValueOnce(null as never);
    await s.refresh();
    expect(s.list).toEqual([]);
  });
  it("keeps the list when the question fails", async () => {
    const s = new AgentNotices();
    asked.mockResolvedValueOnce([n("d1", "research")]);
    await s.refresh();
    asked.mockRejectedValueOnce(new Error("down"));
    await s.refresh();
    expect(s.list).toHaveLength(1);
  });
  it("dismisses at once, tells the back end, and asks again", async () => {
    const s = new AgentNotices();
    asked.mockResolvedValueOnce([n("d1", "research"), n("d2", "other")]);
    await s.refresh();
    dismissed.mockResolvedValueOnce(undefined);
    // The new list is slow: the notice is gone from the screen before it arrives.
    let arrive: (l: AgentNotice[]) => void = () => {};
    asked.mockReturnValueOnce(new Promise<AgentNotice[]>((yes) => (arrive = yes)));
    const done = s.dismiss("d1", "research", "agent_became_shared");
    expect(s.list.map((x) => x.params.agent_id)).toEqual(["other"]);
    arrive([n("d2", "other")]);
    await done;
    expect(dismissed).toHaveBeenCalledWith("d1", "research", "agent_became_shared");
    expect(s.list.map((x) => x.params.agent_id)).toEqual(["other"]);
  });
  it("is not brought back by a list asked for before the dismissal", async () => {
    const s = new AgentNotices();
    let late: (l: AgentNotice[]) => void = () => {};
    asked.mockReturnValueOnce(new Promise<AgentNotice[]>((yes) => (late = yes)));
    const inFlight = s.refresh();
    // The back end is still taking the dismissal when the old reply arrives.
    let stored: () => void = () => {};
    dismissed.mockReturnValueOnce(new Promise<void>((yes) => (stored = yes)));
    asked.mockResolvedValueOnce([]);
    const done = s.dismiss("d1", "research", "agent_became_shared");
    late([n("d1", "research")]);
    await inFlight;
    expect(s.list).toEqual([]);
    stored();
    await done;
    expect(s.list).toEqual([]);
  });
  it("shows it again when the dismissal did not go through", async () => {
    const s = new AgentNotices();
    dismissed.mockRejectedValueOnce(new Error("no"));
    asked.mockResolvedValueOnce([n("d1", "research")]);
    await s.dismiss("d1", "research", "agent_became_shared");
    expect(s.list).toHaveLength(1);
  });
});
