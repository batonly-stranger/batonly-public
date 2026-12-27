import { afterEach, describe, expect, it, vi } from "vitest";
import { fresh, keepRows, pause, SETTLE_MS, type Row } from "./steady";

const key = (s: { id: string }) => s.id;
const ids = (rows: Row<{ id: string }>[]) => rows.map((r) => `${r.item.id}${r.gone ? " (gone)" : ""}`);

describe("rows that keep their place", () => {
  it("never moves or drops a row, and puts new ones at the end", () => {
    let { rows, changed, added } = keepRows([], [{ id: "a" }, { id: "b" }, { id: "c" }], key);
    expect(ids(rows)).toEqual(["a", "b", "c"]);
    expect([changed, added]).toEqual([false, ["a", "b", "c"]]);
    ({ rows, changed, added } = keepRows(rows, [{ id: "c" }, { id: "z" }, { id: "b" }], key));
    expect(ids(rows)).toEqual(["a (gone)", "b", "c", "z"]);
    expect([changed, added]).toEqual([true, ["z"]]);
    // The same list again in another order: nothing changed, nothing moved.
    ({ rows, changed, added } = keepRows(rows, [{ id: "z" }, { id: "b" }, { id: "c" }], key));
    expect(ids(rows)).toEqual(["a (gone)", "b", "c", "z"]);
    expect([changed, added]).toEqual([false, []]);
    // One that comes back takes its old place.
    ({ rows, changed, added } = keepRows(rows, [{ id: "a" }, { id: "b" }, { id: "c" }], key));
    expect(ids(rows)).toEqual(["a", "b", "c", "z (gone)"]);
    expect([changed, added]).toEqual([true, []]);
  });

  it("tells a row that only arrived at the end from a change to the rows shown", () => {
    const first = keepRows([], [{ id: "a", n: 1 }], key).rows;
    // Only an arrival: the rows already shown are as they were.
    expect(keepRows(first, [{ id: "a", n: 1 }, { id: "b", n: 1 }], key)).toMatchObject({ changed: false, added: ["b"] });
    // A row that shows something else now may have another height.
    expect(keepRows(first, [{ id: "a", n: 2 }], key)).toMatchObject({ changed: true, added: [] });
  });

  it("shows the newest item of a row, and one row per key", () => {
    const first = keepRows([], [{ id: "a", n: 1 }], key).rows;
    const { rows, changed, added } = keepRows(
      first,
      [{ id: "a", n: 2 }, { id: "a", n: 3 }, { id: "b", n: 1 }, { id: "b", n: 2 }],
      key,
    );
    expect(rows.map((r) => r.item)).toEqual([{ id: "a", n: 3 }, { id: "b", n: 1 }]);
    expect([changed, added]).toEqual([true, ["b"]]);
  });
});

describe("the pause after a change", () => {
  afterEach(() => vi.useRealTimers());

  it("starts over on every change and ends once", () => {
    vi.useFakeTimers();
    const seen: boolean[] = [];
    const p = pause((on) => seen.push(on));
    p.touch();
    vi.advanceTimersByTime(SETTLE_MS - 1);
    p.touch();
    vi.advanceTimersByTime(SETTLE_MS - 1);
    expect(seen).toEqual([true, true]);
    vi.advanceTimersByTime(1);
    expect(seen).toEqual([true, true, false]);
    p.touch();
    p.stop();
    vi.advanceTimersByTime(SETTLE_MS * 2);
    expect(seen).toEqual([true, true, false, true]);
  });

  it("holds new rows for a moment each, apart from the others", () => {
    vi.useFakeTimers();
    let held = new Set<string>();
    const f = fresh((keys) => (held = keys));
    f.add([]);
    f.add(["a"]);
    vi.advanceTimersByTime(SETTLE_MS - 1);
    f.add(["b"]);
    expect([...held].sort()).toEqual(["a", "b"]);
    vi.advanceTimersByTime(1);
    expect([...held]).toEqual(["b"]);
    vi.advanceTimersByTime(SETTLE_MS);
    expect([...held]).toEqual([]);
    f.add(["c"]);
    f.stop();
    vi.advanceTimersByTime(SETTLE_MS * 2);
    expect([...held]).toEqual(["c"]);
  });
});
