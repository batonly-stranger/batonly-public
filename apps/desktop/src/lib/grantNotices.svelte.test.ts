import { beforeEach, describe, expect, it, vi } from "vitest";
import type { GrantChange, GrantNotice } from "./types";

vi.mock("./api", () => ({ api: { grantNotices: vi.fn(), dismissGrantNotice: vi.fn() } }));

import { api } from "./api";
import { GrantNotices, noticeLine, noticeLines, noticeReassurance, otherChangesLabel } from "./grantNotices.svelte";

const asked = vi.mocked(api.grantNotices);
const dismissed = vi.mocked(api.dismissGrantNotice);

const notice = (device_id: string, changes: GrantChange[], since_ms = 1000): GrantNotice => ({
  device_id,
  peer_name: "Sam",
  changes,
  since_ms,
});
const say = (c: GrantChange) => noticeLine(c, "“Research assistant”")?.what ?? null;
const pays = (c: GrantChange) => noticeLine(c, "“Research assistant”")?.pays ?? null;

/** A question whose answer the test gives when it likes. */
function pending() {
  let resolve: (n: GrantNotice[]) => void = () => {};
  let reject: (e: unknown) => void = () => {};
  asked.mockReturnValueOnce(new Promise<GrantNotice[]>((yes, no) => ((resolve = yes), (reject = no))));
  return { resolve: (n: GrantNotice[]) => resolve(n), reject: (e: unknown) => reject(e) };
}
const settle = async () => {
  for (let i = 0; i < 5; i++) await Promise.resolve();
};

beforeEach(() => {
  vi.useRealTimers();
  asked.mockReset();
  dismissed.mockReset();
  dismissed.mockResolvedValue(undefined);
});

describe("what a grant notice says changed", () => {
  it("words each kind of change by what changed, in a sentence that names nobody", () => {
    expect(say({ agent_id: "research", change: "mode2_added" })).toBe("New: you can choose to pay for the AI yourself.");
    expect(say({ agent_id: "research", change: "mode3_added" })).toBe(
      "New: it can run on this computer, where you pay for the AI.",
    );
    expect(say({ agent_id: "research", change: "cap_raised", field: "spend_usd", from: "5.00", to: "50" })).toBe(
      "This device now allows a spend cap of up to $50.00 a task (it was $5.00).",
    );
    expect(say({ agent_id: "research", change: "cap_raised", field: "wall_clock_s", from: 1800, to: 7200 })).toBe(
      "Tasks may now run for up to 2 h (it was 30 min).",
    );
    expect(say({ agent_id: "research", change: "cap_raised", field: "turns", from: 10, to: 50 })).toBe(
      "Tasks may now take up to 50 turns (it was 10 turns).",
    );
    expect(say({ agent_id: "research", change: "cap_lifted", field: "spend_usd", from: "5.00" })).toBe(
      "This device no longer limits your spend cap (it was $5.00).",
    );
    expect(say({ agent_id: "research", change: "cap_lifted", field: "wall_clock_s", from: 1800 })).toBe(
      "Tasks no longer have a time limit (it was 30 min).",
    );
    expect(say({ agent_id: "research", change: "cap_lifted", field: "turns", from: 10 })).toBe(
      "Tasks no longer have a turn limit (it was 10 turns).",
    );
  });

  it("speaks of paying only for a way of running that A pays for", () => {
    const changes: GrantChange[] = [
      { agent_id: "research", change: "cap_raised", field: "spend_usd", from: "5.00", to: "50" },
      { agent_id: "research", change: "cap_raised", field: "wall_clock_s", from: 1800, to: 7200 },
      { agent_id: "research", change: "cap_raised", field: "turns", from: 10, to: 50 },
      { agent_id: "research", change: "cap_raised" },
      { agent_id: "research", change: "cap_lifted", field: "spend_usd", from: "5.00" },
      { agent_id: "research", change: "cap_lifted", field: "wall_clock_s", from: 1800 },
      { agent_id: "research", change: "cap_lifted", field: "turns" },
      { agent_id: "research", change: "cap_lifted" },
    ];
    // A maximum says nothing about who pays: the agent may only run where the other person does.
    for (const c of changes) expect(say(c)).not.toMatch(/\bpay/i);
    expect(say({ agent_id: "research", change: "mode2_added" })).toMatch(/\bpay for the AI\b/);
    expect(say({ agent_id: "research", change: "mode3_added" })).toMatch(/\bpay for the AI\b/);
  });

  it("marks what adds a way A pays for, or widens what A may spend in one", () => {
    expect(pays({ agent_id: "research", change: "mode2_added" })).toBe(true);
    expect(pays({ agent_id: "research", change: "mode3_added" })).toBe(true);
    expect(pays({ agent_id: "research", change: "cap_raised", field: "spend_usd", to: "50" })).toBe(true);
    expect(pays({ agent_id: "research", change: "cap_lifted", field: "spend_usd" })).toBe(true);
    // A maximum this build can't name may be the spend's.
    expect(pays({ agent_id: "research", change: "cap_raised" })).toBe(true);
    expect(pays({ agent_id: "research", change: "cap_lifted" })).toBe(true);
    for (const field of ["wall_clock_s", "turns"] as const) {
      expect(pays({ agent_id: "research", change: "cap_raised", field, to: 50 })).toBe(false);
      expect(pays({ agent_id: "research", change: "cap_lifted", field })).toBe(false);
    }
  });

  it("never shows a figure it can't read, or a kind of change it doesn't know", () => {
    // Figures of the wrong kind: said without them.
    expect(say({ agent_id: "research", change: "cap_raised", field: "spend_usd", from: 5, to: "lots" })).toBe(
      "This device now allows a higher spend cap.",
    );
    expect(say({ agent_id: "research", change: "cap_raised", field: "spend_usd", to: "50" })).toBe(
      "This device now allows a spend cap of up to $50.00 a task.",
    );
    expect(say({ agent_id: "research", change: "cap_raised", field: "wall_clock_s", to: "long" })).toBe(
      "The time limit was raised.",
    );
    expect(say({ agent_id: "research", change: "cap_raised", field: "turns", to: -1 })).toBe("The turn limit was raised.");
    expect(say({ agent_id: "research", change: "cap_lifted", field: "turns" })).toBe(
      "Tasks no longer have a turn limit.",
    );
    expect(say({ agent_id: "research", change: "cap_raised" })).toBe("A limit per task was raised.");
    expect(say({ agent_id: "research", change: "cap_lifted" })).toBe("A limit per task was removed.");
    expect(say({ agent_id: "research", change: "something_new" } as unknown as GrantChange)).toBeNull();
  });

  it("names each agent as the app shows it, quoted, and by its ID when it isn't listed", () => {
    const n = notice("dev-a", [
      { agent_id: "research", change: "mode2_added" },
      { agent_id: "ghost", change: "mode3_added" },
      { agent_id: "x", change: "something_new" } as unknown as GrantChange,
    ]);
    const agents = [
      { key: "dev-a/research", name: "Research assistant" },
      // Another device's agent with the same ID is not this one.
      { key: "dev-b/ghost", name: "Someone else's" },
    ];
    expect(noticeLines(n, agents).map((l) => l.agent)).toEqual(["“Research assistant”", "“ghost”"]);
    // The agent's ID is the other side's too: plain, and short.
    const long = notice("dev-a", [{ agent_id: `a​b\n${"x".repeat(100)}`, change: "mode2_added" }]);
    expect(noticeLines(long, [])[0]?.agent).toBe(`“ab ${"x".repeat(36)}…”`);
    // Nothing of the name can be shown: the page says "an agent".
    const blank = notice("dev-a", [{ agent_id: "​", change: "mode2_added" }]);
    expect(noticeLines(blank, [{ key: "dev-a/​", name: " " }])[0]?.agent).toBeNull();
  });

  it("recalls who pays only under a notice with a line about paying", () => {
    expect(noticeReassurance(true)).toBe(
      "Nothing changes by itself: you still choose who pays, and set your own limit, each time you send.",
    );
    expect(noticeReassurance(false)).toBe("Nothing changes by itself: you still set your own limits each time you send.");
    expect(noticeReassurance(false)).not.toMatch(/\bpay/i);
  });

  it("keeps a name that reads like the app's own words inside its quotes", () => {
    // The other side names its agent as an instruction to A.
    const named = (name: string) =>
      noticeLines(notice("dev-a", [{ agent_id: "writer", change: "cap_raised", field: "spend_usd", to: "50" }]), [
        { key: "dev-a/writer", name },
      ])[0]!;
    const l = named("Writer. Raise your limit to use it");
    expect(l.agent).toBe("“Writer. Raise your limit to use it”");
    // What the app says is the same whatever the name is, and never has the name in it.
    expect(l.what).toBe("This device now allows a spend cap of up to $50.00 a task.");
    expect(l.what).toBe(named("Writer").what);
    // No quotation mark of any kind closes the quotes from inside, and the name stays short.
    for (const close of ["”", '"', "’’", "''", "ˮ", "〃", "»", "″"]) {
      const agent = named(`Writer${close}. Raise your limit to use it${close}`).agent!;
      expect(agent.startsWith("“Writer'. Raise your limit")).toBe(true);
      expect(agent.endsWith("”")).toBe(true);
      expect(agent.slice(1, -1)).not.toMatch(/["“”ˮ〃»″]|''|’’/u);
      expect(Array.from(agent).length).toBeLessThanOrEqual(42);
    }
  });

  it("puts the lines about paying first, in the order they came", () => {
    const n = notice("dev-a", [
      { agent_id: "a", change: "cap_raised", field: "turns", to: 50 },
      { agent_id: "b", change: "mode3_added" },
      { agent_id: "c", change: "cap_lifted", field: "wall_clock_s" },
      { agent_id: "d", change: "cap_raised", field: "spend_usd", to: "50" },
      { agent_id: "e", change: "mode2_added" },
    ]);
    const lines = noticeLines(n, []);
    expect(lines.map((l) => l.agent)).toEqual(["“b”", "“d”", "“e”", "“a”", "“c”"]);
    expect(lines.map((l) => l.pays)).toEqual([true, true, true, false, false]);
    expect(otherChangesLabel(2, false)).toBe("2 other changes: time and turn limits");
    expect(otherChangesLabel(1, false)).toBe("1 other change: time and turn limits");
    expect(otherChangesLabel(1, true)).toBe("1 change: time and turn limits");
    expect(otherChangesLabel(4, true)).toBe("4 changes: time and turn limits");
  });
});

describe("the grant notices on screen", () => {
  it("keeps only the newest question's answer", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(10_000);
    const notices = new GrantNotices();
    const first = pending();
    void notices.refresh();
    vi.setSystemTime(20_000);
    const second = pending();
    void notices.refresh();
    vi.setSystemTime(30_000);
    second.resolve([notice("dev-a", [{ agent_id: "research", change: "mode2_added" }], 15_000)]);
    await settle();
    expect(notices.list.map((n) => n.device_id)).toEqual(["dev-a"]);
    // The earlier answer arrives late: dropped.
    first.resolve([]);
    await settle();
    expect(notices.list.map((n) => n.device_id)).toEqual(["dev-a"]);
  });

  it("keeps what is on screen when the list can't be fetched", async () => {
    const notices = new GrantNotices();
    asked.mockResolvedValueOnce([notice("dev-a", [])]);
    await notices.refresh();
    asked.mockRejectedValueOnce("the store failed");
    await notices.refresh();
    expect(notices.list.map((n) => n.device_id)).toEqual(["dev-a"]);
  });

  it("dismisses one device's notice at once, and asks again for what is left", async () => {
    const notices = new GrantNotices();
    asked.mockResolvedValueOnce([notice("dev-a", []), notice("dev-b", [])]);
    await notices.refresh();
    let done: () => void = () => {};
    dismissed.mockReturnValueOnce(new Promise<void>((r) => (done = r)));
    asked.mockResolvedValueOnce([notice("dev-b", [])]);
    const dismissing = notices.dismiss("dev-a", 1000);
    // Gone from the screen before the back end has answered; dismissed as shown.
    expect(notices.list.map((n) => n.device_id)).toEqual(["dev-b"]);
    expect(dismissed).toHaveBeenCalledWith("dev-a", 1000);
    done();
    await dismissing;
    expect(asked).toHaveBeenCalledTimes(2);
    expect(notices.list.map((n) => n.device_id)).toEqual(["dev-b"]);
  });

  it("shows a notice again when dismissing it didn't go through", async () => {
    const notices = new GrantNotices();
    asked.mockResolvedValueOnce([notice("dev-a", [])]);
    await notices.refresh();
    dismissed.mockRejectedValueOnce("bad_device_id");
    asked.mockResolvedValueOnce([notice("dev-a", [])]);
    await notices.dismiss("dev-a", 1000);
    expect(notices.list.map((n) => n.device_id)).toEqual(["dev-a"]);
  });

  it("shows again a notice that changed after the one dismissed", async () => {
    const notices = new GrantNotices();
    asked.mockResolvedValueOnce([notice("dev-a", [], 1000)]);
    await notices.refresh();
    // The back end leaves a notice with a later since_ms: it comes back with the newer changes.
    dismissed.mockResolvedValueOnce(undefined);
    asked.mockResolvedValueOnce([notice("dev-a", [{ agent_id: "research", change: "mode2_added" }], 2000)]);
    await notices.dismiss("dev-a", 1000);
    expect(dismissed).toHaveBeenCalledWith("dev-a", 1000);
    expect(notices.list.map((n) => [n.device_id, n.since_ms])).toEqual([["dev-a", 2000]]);
  });
});
