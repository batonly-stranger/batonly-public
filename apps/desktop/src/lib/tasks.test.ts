import { describe, expect, it } from "vitest";
import { completeView, mergeTask, NO_ACTIONS, upsertTask, upsertTasks } from "./tasks";
import type { TaskActions, TaskView, WhyNot } from "./types";

/** Actions told apart by their resubmit reason. */
const acts = (why: WhyNot): TaskActions => ({ ...NO_ACTIONS, resubmit: { allowed: false, why_not: why } });
const ALLOWED: TaskActions = { ...NO_ACTIONS, resubmit: { allowed: true, why_not: null } };

/** A view of task "t1": its fields at `version`, its actions computed from `actionsVersion` at `rev`. */
function view(version: number, actionsVersion: number, rev: number, actions: TaskActions, more: Partial<TaskView> = {}): TaskView {
  return {
    local_id: "t1",
    title: `at version ${version}`,
    version,
    reason_params: {},
    actions,
    actions_rev: rev,
    actions_version: actionsVersion,
    ...more,
  } as TaskView;
}

const shown = (t: TaskView) => ({
  title: t.title,
  version: t.version,
  actions: t.actions,
  actions_version: t.actions_version,
  actions_rev: t.actions_rev,
});

describe("merging an update into the task held", () => {
  it("takes a newer version whole", () => {
    const held = view(3, 3, 10, acts("max_attempts"));
    const next = view(4, 4, 11, ALLOWED);
    expect(mergeTask(held, next)).toEqual(next);
  });

  it("drops an update that brings nothing newer, and keeps the object held", () => {
    const held = view(4, 4, 11, ALLOWED);
    expect(mergeTask(held, view(3, 3, 10, acts("max_attempts")))).toBe(held);
    // The same update twice.
    expect(mergeTask(held, view(4, 4, 11, ALLOWED))).toBe(held);
  });

  it("takes actions that changed without the version, and keeps the fields", () => {
    const held = view(4, 4, 11, ALLOWED);
    const merged = mergeTask(held, view(4, 4, 12, acts("conversation_moved_on")));
    expect(shown(merged)).toEqual({
      title: "at version 4",
      version: 4,
      actions: acts("conversation_moved_on"),
      actions_version: 4,
      actions_rev: 12,
    });
  });

  it("keeps actions of a newer task version over a later computation from an older one", () => {
    // Out of order: an update of version 3, computed later (rev 20), arrives
    // after version 4 (rev 11). Neither its fields nor its actions are newer.
    const held = view(4, 4, 11, ALLOWED);
    expect(mergeTask(held, view(3, 3, 20, acts("grant_revoked")))).toBe(held);
    // And the other way round: version 4 arrives second and wins both.
    const late = view(3, 3, 20, acts("grant_revoked"));
    expect(shown(mergeTask(late, held))).toEqual(shown(held));
  });

  it("takes a command reply's newer actions and keeps the newer fields it holds", () => {
    // The reply's fields are of version 4, which is held; its actions were
    // computed from the task as stored then, version 5.
    const held = view(4, 4, 11, acts("max_attempts"));
    const reply = view(4, 5, 12, ALLOWED, { title: "the reply" });
    const merged = mergeTask(held, reply);
    expect(shown(merged)).toEqual({ title: "at version 4", version: 4, actions: ALLOWED, actions_version: 5, actions_rev: 12 });
    // The event for version 5 arrives after: its fields win; its actions
    // (same task version, computed earlier) don't replace the reply's.
    const event = view(5, 5, 11, acts("max_attempts"));
    expect(shown(mergeTask(merged, event))).toEqual({
      title: "at version 5",
      version: 5,
      actions: ALLOWED,
      actions_version: 5,
      actions_rev: 12,
    });
    // The other order ends the same.
    expect(shown(mergeTask(mergeTask(held, event), reply))).toEqual(shown(mergeTask(merged, event)));
  });

  it("takes a reply's older fields with newer actions apart", () => {
    // Held: version 6. A reply of version 5 whose actions were computed from version 6, later.
    const held = view(6, 6, 30, acts("max_attempts"));
    const merged = mergeTask(held, view(5, 6, 31, ALLOWED));
    expect(shown(merged)).toEqual({ title: "at version 6", version: 6, actions: ALLOWED, actions_version: 6, actions_rev: 31 });
  });

  it("allows nothing for a view without the new fields, as of its own version", () => {
    const bare = { local_id: "t1", title: "bare", version: 5 } as TaskView;
    expect(completeView(bare)).toEqual({
      local_id: "t1",
      title: "bare",
      version: 5,
      reason_params: {},
      actions: NO_ACTIONS,
      actions_rev: 0,
      actions_version: 5,
    });
    // A complete view is left as it is.
    const full = view(5, 5, 1, ALLOWED);
    expect(completeView(full)).toBe(full);

    // Newer fields without actions: the older actions held aren't shown with them.
    const held = view(4, 4, 11, ALLOWED);
    const merged = mergeTask(held, bare);
    expect(shown(merged)).toEqual({ title: "bare", version: 5, actions: NO_ACTIONS, actions_version: 5, actions_rev: 0 });
    // The same version without actions changes nothing: the held ones are from that version, computed later.
    const same = view(5, 5, 3, ALLOWED);
    expect(mergeTask(same, bare)).toBe(same);
    // An older one neither.
    expect(mergeTask(view(6, 6, 1, ALLOWED), bare).version).toBe(6);
    // Real actions for that version then replace the placeholder.
    expect(mergeTask(merged, view(5, 5, 12, ALLOWED)).actions).toEqual(ALLOWED);
  });
});

describe("the task list", () => {
  const other = { ...view(1, 1, 1, NO_ACTIONS), local_id: "t2" };

  it("puts a task it doesn't hold first", () => {
    const tasks = [other];
    const t = view(1, 1, 1, ALLOWED);
    const next = upsertTask(tasks, t);
    expect(next.map((x) => x.local_id)).toEqual(["t1", "t2"]);
    expect(tasks).toEqual([other]);
  });

  it("merges into the task held, in place in the order", () => {
    const tasks = [other, view(4, 4, 11, ALLOWED)];
    const next = upsertTask(tasks, view(4, 4, 12, acts("grant_expired")));
    expect(next.map((x) => x.local_id)).toEqual(["t2", "t1"]);
    expect(next[1]?.actions).toEqual(acts("grant_expired"));
    expect(next[0]).toBe(other);
  });

  it("returns the same list when the update is stale", () => {
    const tasks = [other, view(4, 4, 11, ALLOWED)];
    expect(upsertTask(tasks, view(3, 3, 50, acts("grant_expired")))).toBe(tasks);
  });

  it("ends on the same task whatever order a snapshot, events and a reply arrive in", () => {
    // Every view has fields of its own (its version is in the title), so
    // fields taken from the wrong view show.
    const updates = [
      { local_id: "t1", title: "at version 1", version: 1 } as TaskView,
      view(2, 2, 5, acts("max_attempts")),
      // Computed last of all, but from an older task: the highest rev, and it must not win.
      view(3, 3, 50, acts("grant_expired")),
      view(4, 4, 6, acts("conversation_moved_on")),
      // A command's reply: fields of version 5, actions of the task as stored then (version 6).
      view(5, 6, 8, acts("grant_revoked")),
      // The newest fields, with actions computed before the reply's.
      view(6, 6, 7, acts("spend_used_up")),
    ];
    expect(new Set(updates.map((u) => u.title)).size).toBe(updates.length);
    const orders = permutations(updates);
    expect(orders).toHaveLength(720);
    for (const order of orders) {
      const [t] = order.reduce<TaskView[]>(upsertTask, []);
      // The fields of one view and the actions of another.
      expect(t && shown(t), order.map((u) => u.version).join(",")).toEqual({
        title: "at version 6",
        version: 6,
        actions: acts("grant_revoked"),
        actions_version: 6,
        actions_rev: 8,
      });
      // All at once, as a snapshot is merged, ends the same.
      const [all] = upsertTasks([], order);
      expect(all && shown(all)).toEqual(t && shown(t));
    }
  });
});

describe("merging many updates at once", () => {
  const other = (id: string, version = 1) => ({ ...view(version, version, 1, NO_ACTIONS), local_id: id, title: `${id} at ${version}` });

  it("gives what one update at a time gives, in the same order", () => {
    const held = [other("a"), other("b"), other("c")];
    const updates = [other("d"), other("b", 2), other("e"), other("a", 0), other("d", 3), other("e", 0), other("c", 5)];
    const oneByOne = updates.reduce<TaskView[]>(upsertTask, held);
    expect(upsertTasks(held, updates)).toEqual(oneByOne);
    expect(upsertTasks(held, updates).map((t) => t.title)).toEqual(["e at 1", "d at 3", "a at 1", "b at 2", "c at 5"]);
    // The list given isn't changed.
    expect(held.map((t) => t.title)).toEqual(["a at 1", "b at 1", "c at 1"]);
  });

  it("returns the same list when nothing is newer", () => {
    const held = [other("a", 2), other("b", 2)];
    expect(upsertTasks(held, [])).toBe(held);
    expect(upsertTasks(held, [other("a", 1), other("b", 2)])).toBe(held);
  });

  it("completes the views it adds", () => {
    const [t] = upsertTasks([], [{ local_id: "x", version: 3 } as TaskView]);
    expect(t?.actions).toEqual(NO_ACTIONS);
    expect(t?.actions_version).toBe(3);
  });

  it("merges a snapshot of many tasks in one pass", () => {
    const n = 20_000;
    const snapshot = Array.from({ length: n }, (_, i) => other(`t${i}`));
    let lookups = 0;
    // Count how often a task's ID is read: once or twice per task, not once per pair of tasks.
    const counted = snapshot.map(
      (t) =>
        new Proxy(t, {
          get: (target, key, receiver) => {
            if (key === "local_id") lookups += 1;
            return Reflect.get(target, key, receiver) as unknown;
          },
        }),
    );
    const merged = upsertTasks([], counted);
    expect(merged).toHaveLength(n);
    expect(lookups).toBeLessThan(n * 10);
    lookups = 0;
    expect(upsertTasks(merged, counted)).toBe(merged);
    expect(lookups).toBeLessThan(n * 10);
  });
});

function permutations<T>(items: T[]): T[][] {
  if (items.length <= 1) return [items];
  return items.flatMap((x, i) => permutations([...items.slice(0, i), ...items.slice(i + 1)]).map((rest) => [x, ...rest]));
}
