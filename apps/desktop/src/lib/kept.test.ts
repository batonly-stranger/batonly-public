import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./api", () => ({ api: { keptValues: vi.fn(), keepValue: vi.fn() } }));

import { api } from "./api";
import { DRAFT_PREFIX, Kept, kept, loadKept, PAIR_NAME, SAVE_DELAY_MS } from "./kept";
import { clearDraft, loadDraft, saveDraft } from "./resend";

const mocked = vi.mocked(api);
const DRAFT = `${DRAFT_PREFIX}dev-a/research`;

/** A web view storage of an earlier version, in memory. */
function webStorage(entries: Record<string, string>): Storage {
  const m = new Map(Object.entries(entries));
  return {
    get length() {
      return m.size;
    },
    key: (i: number) => [...m.keys()][i] ?? null,
    getItem: (k: string) => m.get(k) ?? null,
    setItem: (k: string, v: string) => void m.set(k, v),
    removeItem: (k: string) => void m.delete(k),
    clear: () => m.clear(),
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  mocked.keepValue.mockResolvedValue(undefined);
});

describe("whenLoaded", () => {
  it("settles on load and on loadFailed, and a later load or loadFailed does not unsettle it", async () => {
    const a = new Kept(async () => {}, 0);
    let done = false;
    void a.whenLoaded().then(() => (done = true));
    await Promise.resolve();
    expect(done).toBe(false);
    a.load({}, 1);
    await a.whenLoaded();
    expect(done).toBe(true);
    a.loadFailed();
    a.load({}, 2);
    await a.whenLoaded();
    const b = new Kept(async () => {}, 0);
    b.loadFailed();
    await b.whenLoaded();
  });
});

describe("what the window keeps (AD-10)", () => {
  it("sends every change on to the Rust side, numbered, and reads its own copy at once", () => {
    const sent: [string, string | null, number][] = [];
    const k = new Kept(async (key, value, seq) => void sent.push([key, value, seq]), 0);
    k.setItem(DRAFT, "one");
    k.setItem(PAIR_NAME, "Sam's Mac");
    k.removeItem(DRAFT);
    expect(k.getItem(DRAFT)).toBeNull();
    expect(k.getItem(PAIR_NAME)).toBe("Sam's Mac");
    expect(sent).toEqual([
      [DRAFT, "one", 1],
      [PAIR_NAME, "Sam's Mac", 2],
      [DRAFT, null, 3],
    ]);
    // Nothing else is kept.
    k.setItem("batonly.settings", "x");
    k.setItem(DRAFT_PREFIX, "x");
    expect(sent).toHaveLength(3);
    expect(k.length).toBe(1);
    expect(k.key(0)).toBe(PAIR_NAME);
  });

  it("sends a change at most a delay after the first unsent one, however long the typing goes on", () => {
    vi.useFakeTimers();
    try {
      const sent: [string, string | null, number][] = [];
      const k = new Kept(async (key, value, seq) => void sent.push([key, value, seq]));
      // A change every 200 ms, for more than twice the delay.
      for (let i = 1; i <= 7; i++) {
        k.setItem(DRAFT, "x".repeat(i));
        vi.advanceTimersByTime(200);
      }
      // Sent at 500 ms (as typed by then) and at 1100 ms (from the change at 600 ms), not held back by later ones.
      expect(sent).toEqual([
        [DRAFT, "xxx", 1],
        [DRAFT, "xxxxxx", 2],
      ]);
      vi.advanceTimersByTime(SAVE_DELAY_MS);
      expect(sent.at(-1)).toEqual([DRAFT, "xxxxxxx", 3]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("sends a key's changes at most once per delay, the last one, and all at once on flush (S4)", () => {
    vi.useFakeTimers();
    try {
      const sent: [string, string | null, number][] = [];
      const k = new Kept(async (key, value, seq) => void sent.push([key, value, seq]));
      k.setItem(DRAFT, "H");
      k.setItem(DRAFT, "He");
      k.setItem(DRAFT, "Hel");
      // The window's copy reads at once; nothing has gone out yet.
      expect(k.getItem(DRAFT)).toBe("Hel");
      vi.advanceTimersByTime(SAVE_DELAY_MS - 1);
      expect(sent).toEqual([]);
      vi.advanceTimersByTime(1);
      expect(sent).toEqual([[DRAFT, "Hel", 1]]);
      // Typing again, then the dialog closes before the delay is up.
      k.setItem(DRAFT, "Hello");
      k.setItem(PAIR_NAME, "Sam");
      k.flush();
      expect(sent).toEqual([
        [DRAFT, "Hel", 1],
        [DRAFT, "Hello", 2],
        [PAIR_NAME, "Sam", 3],
      ]);
      vi.advanceTimersByTime(SAVE_DELAY_MS * 2);
      expect(sent).toHaveLength(3);
      // A removal waits the same way, and replaces a change that waited.
      k.setItem(DRAFT, "x");
      k.removeItem(DRAFT);
      vi.advanceTimersByTime(SAVE_DELAY_MS);
      expect(sent.at(-1)).toEqual([DRAFT, null, 4]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("never throws when a change can't be kept", () => {
    const k = new Kept(() => Promise.reject(new Error("disk full")), 0);
    expect(() => k.setItem(DRAFT, "x")).not.toThrow();
    const throwing = new Kept(() => {
      throw new Error("no backend");
    }, 0);
    expect(() => throwing.setItem(DRAFT, "x")).not.toThrow();
    expect(throwing.getItem(DRAFT)).toBe("x");
  });

  it("loads what was kept under the changes made since, and numbers later changes above it", async () => {
    const sent: number[] = [];
    const k = new Kept(async (_k, _v, seq) => void sent.push(seq), 0);
    k.setItem(PAIR_NAME, "typed before the load");
    mocked.keptValues.mockResolvedValue({ values: { [DRAFT]: "kept", [PAIR_NAME]: "older", other: "x" }, seq: 40 });
    await loadKept(k, null);
    expect(k.getItem(DRAFT)).toBe("kept");
    expect(k.getItem(PAIR_NAME)).toBe("typed before the load");
    expect(k.getItem("other")).toBeNull();
    k.setItem(DRAFT, "new");
    expect(sent).toEqual([1, 41]);
  });

  it("moves what an earlier version left in the web view's storage, and removes it there", async () => {
    mocked.keptValues.mockResolvedValue({ values: {}, seq: 0 });
    const web = webStorage({
      [DRAFT]: "old draft",
      [PAIR_NAME]: "Old name",
      "batonly.first_run.age_terms_seen.v1": "1",
    });
    const k = new Kept(undefined, 0);
    await loadKept(k, web);
    expect(k.getItem(DRAFT)).toBe("old draft");
    expect(k.getItem(PAIR_NAME)).toBe("Old name");
    expect(web.getItem(DRAFT)).toBeNull();
    expect(web.getItem(PAIR_NAME)).toBeNull();
    // Not ours to move.
    expect(web.getItem("batonly.first_run.age_terms_seen.v1")).toBe("1");
    expect(mocked.keepValue).toHaveBeenCalledWith(DRAFT, "old draft", 1);
    expect(mocked.keepValue).toHaveBeenCalledWith(PAIR_NAME, "Old name", 2);
  });

  it("starts without drafts when nothing kept can be read", async () => {
    mocked.keptValues.mockRejectedValue("no backend");
    const k = new Kept();
    await expect(loadKept(k, null)).resolves.toBeUndefined();
    expect(k.length).toBe(0);
  });

  it("is where drafts go by default", () => {
    const draft = { prompt: "Hello", skillId: "", mode: 1, spend: "", minutes: null, turns: null };
    saveDraft("dev-a/research", draft);
    expect(loadDraft("dev-a/research")?.prompt).toBe("Hello");
    kept.flush();
    expect(mocked.keepValue).toHaveBeenCalledWith(DRAFT, expect.stringContaining('"prompt":"Hello"'), expect.any(Number));
    clearDraft("dev-a/research");
    expect(loadDraft("dev-a/research")).toBeNull();
    kept.flush();
    expect(mocked.keepValue).toHaveBeenLastCalledWith(DRAFT, null, expect.any(Number));
  });
});
