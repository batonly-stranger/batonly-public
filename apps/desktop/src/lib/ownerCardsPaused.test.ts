// C61 (Dee, 17 Dec): the owner's card list says a card that never started because sharing was paused did not start,
// and keeps "Your agent stopped before it finished." for a card that did start or that cannot be told.
import { describe, expect, it } from "vitest";
import { causeLine, ownerGroups, type ActivityTaskLike } from "./ownerCards";

const NEVER = "Sharing was paused, so this card did not start.";
const STOPPED = "Your agent stopped before it finished.";

const t = (more: Partial<ActivityTaskLike> = {}): ActivityTaskLike => ({
  task_id: "t",
  state: "TASK_STATE_CANCELED",
  reason: "sharing_paused",
  created_at: "2026-12-17T11:07:00Z",
  ended_at: "2026-12-17T11:07:01Z",
  ...more,
});

describe("causeLine for a pause (C61)", () => {
  it("says the card did not start when it was received and never started", () => {
    expect(causeLine(t())).toBe(NEVER);
    expect(causeLine(t({ started_at: null }))).toBe(NEVER);
  });
  it("keeps the stopped line for a card that started", () => {
    expect(causeLine(t({ started_at: "2026-12-17T11:07:00Z" }))).toBe(STOPPED);
  });
  it("keeps the stopped line when it cannot tell", () => {
    expect(causeLine(t({ created_at: undefined }))).toBe(STOPPED);
    expect(causeLine(t({ created_at: "" }))).toBe(STOPPED);
    expect(causeLine(t({ created_at: null }))).toBe(STOPPED);
    expect(causeLine(t({ state: "TASK_STATE_FAILED" }))).toBe(STOPPED);
    expect(causeLine(t({ state: "" }))).toBe(STOPPED);
  });
  it("leaves interrupted as it was, started or not", () => {
    expect(causeLine(t({ reason: "interrupted" }))).toBe(STOPPED);
  });
  it("shows the line on the finished row, with the stopped mark and nothing to press", () => {
    const now = Date.parse("2026-12-17T11:07:01Z") + 1000;
    const g = ownerGroups([], { recent: [t()] }, now);
    expect(g.finished).toHaveLength(1);
    expect(g.finished[0]?.cause).toBe(NEVER);
    expect(g.finished[0]?.took).toBeNull();
  });
});
