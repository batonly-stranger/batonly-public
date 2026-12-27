// C53 check 5 (Tess, Windows): "Pass it back" on a done card while the owner is off. The app queues the change (a task
// with no state after the done one); the page shows it as it shows a new pass: still with the friend, the off line.
import { describe, expect, it, vi } from "vitest";
import { openFriendChannel, pageTaskOf, type ChannelApi } from "./friendChannel";
import type { AgentSummary, TaskView } from "./types";

const OWNER = "own".padEnd(43, "o");
const base = {
  task_id: null,
  context_id: "c1",
  agent_key: `${OWNER}/hermes`,
  skill_id: "trip",
  delivery: "queued",
  state: null,
  reason: null,
  reason_params: {},
  status_message: null,
  artifacts: [],
  created_at: "2026-12-16T10:00:00Z",
  updated_at: "2026-12-16T10:00:00Z",
};
const mk = (over: Partial<TaskView>) => ({ ...base, ...over }) as unknown as TaskView;
const v1 = mk({
  local_id: "l1",
  task_id: "t1",
  delivery: "acked",
  state: "TASK_STATE_COMPLETED",
  artifacts: [{ name: "Trip", media_type: "text/markdown", text: "Day 1", size: 5 }] as TaskView["artifacts"],
});
const change = (over: Partial<TaskView> = {}) => mk({ local_id: "l2", created_at: "2026-12-16T11:00:00Z", updated_at: "2026-12-16T11:00:00Z", ...over });

describe("a change asked for on a done card", () => {
  it("queued while the owner is off: waiting, owner off, Version 1 kept", () => {
    for (const delivery of ["sending", "queued"] as const) {
      const t = pageTaskOf([v1, change({ delivery })], "p1", "trip", null);
      expect(t).toMatchObject({ id: "p1", hand: "friend", state: "waiting", reason: "owner_off" });
      expect(t.versions).toHaveLength(1);
      expect(t.versions[0]).toMatchObject({ n: 1, text: "Day 1" });
    }
  });

  it("the owner has it: with the agent (the card's moment says it has it)", () => {
    for (const delivery of ["delivered", "acked"] as const) {
      const t = pageTaskOf([v1, change({ delivery })], "p1", "trip", null);
      expect(t).toMatchObject({ hand: "agent", state: "working" });
      expect(t.versions).toHaveLength(1);
    }
  });

  it("waited too long: the slip, Version 1 kept", () => {
    const t = pageTaskOf([v1, change({ delivery: "expired" })], "p1", "trip", null);
    expect(t).toMatchObject({ hand: "friend", state: "not_done", cause: { code: "waited_too_long" } });
    expect(t.versions).toHaveLength(1);
  });

  it("once the change has a state it is the page's task as before", () => {
    const t = pageTaskOf([v1, change({ delivery: "acked", state: "TASK_STATE_WORKING" })], "p1", "trip", null);
    expect(t).toMatchObject({ hand: "agent", state: "working" });
  });

  it("'Don't send it' cancels the queued change", async () => {
    const cancel = vi.fn(async () => change());
    const c: ChannelApi = {
      agents: vi.fn(async () => [{ key: `${OWNER}/hermes`, peer_name: "S", agent_id: "hermes", name: "H", description: "", skills: [], plain_chat: "auto", modes: [1], default_mode: 1, cards: [], card_revision: 1 } as unknown as AgentSummary]),
      tasks: vi.fn(async () => [v1, change()]),
      send: vi.fn(async () => change()),
      answer: vi.fn(async () => change()),
      cancel,
      onTaskUpdated: vi.fn(async () => () => {}),
      onAgentsChanged: vi.fn(async () => () => {}),
    };
    const ch = openFriendChannel({ owner: OWNER, ownerName: "Sam", commands: c });
    const got: Record<string, unknown>[] = [];
    ch.subscribe((m) => got.push(m));
    await ch.ready;
    ch.send({ type: "list_tasks" });
    await vi.waitFor(() => expect(got.some((m) => m.type === "tasks")).toBe(true));
    const id = (got.find((m) => m.type === "tasks")!.tasks as Array<{ id: string }>)[0]!.id;
    ch.send({ type: "take_back", id });
    await vi.waitFor(() => expect(cancel).toHaveBeenCalledWith("l2"));
  });
});
