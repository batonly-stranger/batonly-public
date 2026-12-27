// A change queued on a done card while the owner is off: the page task is marked `queuedChange`, so the page shows the
// off line and no "Don't send it" (the app can only queue a cancel behind it). A first pass is not marked.
import { describe, expect, it } from "vitest";
import { pageTaskOf } from "./friendChannel";
import type { TaskView } from "./types";

const base = {
  task_id: null,
  context_id: "c1",
  agent_key: `${"own".padEnd(43, "o")}/hermes`,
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

describe("a queued change after a done version", () => {
  it("waiting, owner off, marked queuedChange, Version 1 kept", () => {
    for (const delivery of ["sending", "queued"] as const) {
      const change = mk({ local_id: "l2", delivery, created_at: "2026-12-16T11:00:00Z", updated_at: "2026-12-16T11:00:00Z" });
      const t = pageTaskOf([v1, change], "p1", "trip", null) as Record<string, unknown> & { versions: unknown[] };
      expect(t).toMatchObject({ hand: "friend", state: "waiting", reason: "owner_off", queuedChange: true });
      expect(t.versions).toHaveLength(1);
    }
  });

  it("a first pass waiting for the owner is not marked", () => {
    const t = pageTaskOf([mk({ local_id: "l1", delivery: "sending" })], "p1", "trip", null) as Record<string, unknown>;
    expect(t).toMatchObject({ state: "waiting", reason: "owner_off" });
    expect(t.queuedChange).toBeUndefined();
  });
});
