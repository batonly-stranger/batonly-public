// C89 (#1777): one card is one row, at its newest version, wherever it is now.
import { describe, expect, it } from "vitest";
import { ownerGroups, type ActivityTaskLike } from "../lib/ownerCards";

const NOW = Date.parse("2026-12-16T12:00:00");
const iso = (h: number, m = 0) => new Date(Date.parse("2026-12-16T00:00:00") + (h * 60 + m) * 60_000).toISOString();
const done = (id: string, version: number | null, card: string | null, end: number): ActivityTaskLike => ({
  task_id: id,
  state: "TASK_STATE_COMPLETED",
  started_at: iso(end - 1),
  ended_at: iso(end),
  card_id: card,
  version,
  requester_kind: "iphone",
});

describe("a card with two versions", () => {
  it("is one finished row, the newest version", () => {
    const g = ownerGroups([], { recent: [done("t2", 2, "t1", 10), done("t1", 1, "t1", 9)] }, NOW);
    expect(g.finished.map((r) => r.taskId)).toEqual(["t2"]);
  });
  it("the newest version's mark decides: Version 1 done, Version 2 stopped is Stopped", () => {
    const v2 = { ...done("t2", 2, "t1", 10), state: "TASK_STATE_CANCELED", reason: "canceled_by_requester" };
    const g = ownerGroups([], { recent: [v2, done("t1", 1, "t1", 9)] }, NOW);
    expect(g.finished).toHaveLength(1);
    expect(g.finished[0]?.mark).toBe("Stopped");
  });
  it("shows once where it is now: Version 2 with the agent hides Version 1 in Finished today", () => {
    const running = { task_id: "t2", state: "TASK_STATE_WORKING", started_at: iso(11), card_id: "t1", version: 2 };
    const g = ownerGroups([], { running: [running], recent: [done("t1", 1, "t1", 9)] }, NOW);
    expect(g.agent.map((r) => r.taskId)).toEqual(["t2"]);
    expect(g.finished).toEqual([]);
  });
  it("shows once where it is now: Version 2 in your hand hides Version 1", () => {
    const g = ownerGroups(
      [{ task_id: "t2", text: "make it shorter", card_id: "t1", version: 2 }],
      { recent: [done("t1", 1, "t1", 9)] },
      NOW,
    );
    expect(g.hand.map((r) => r.taskId)).toEqual(["t2"]);
    expect(g.finished).toEqual([]);
  });
  it("leaves tasks with no card or version alone, and two different cards apart", () => {
    const g = ownerGroups([], { recent: [done("a", null, null, 9), done("b", 1, "b", 9), done("c", 1, "c", 10)] }, NOW);
    expect(g.finished.map((r) => r.taskId).sort()).toEqual(["a", "b", "c"]);
  });
});
