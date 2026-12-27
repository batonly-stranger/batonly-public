// @vitest-environment happy-dom
//
// C106 follow-up (Tess, Mac, tip 72d82dc8): after "Turn sharing on" the main window still said "Sharing is off". Since
// #1885 the window's state reads have two places in Rust, and a read past them is refused (`service_calls_pending`).
// The re-read on the turn-on's event was refused, kept "off", and no other event came. A failed quiet re-read is now
// tried again a little later.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import MyAgentStart from "./MyAgentStart.svelte";
import SharingSwitch from "./SharingSwitch.svelte";
import { OFF_LINE } from "../lib/myAgent";
import { ON_LINE } from "../lib/sharingSwitch";
import { REREAD_AFTER_MS, REREAD_TRIES } from "../lib/rereadLater";
import type { MyAgentReads } from "../lib/myAgent";

const api = vi.hoisted(() => ({
  connectorState: vi.fn(),
  connectorTurnOff: vi.fn(),
  connectorStartError: vi.fn(async () => null),
  shareOpenclawPutBackFailed: vi.fn(async () => ({ failed: false })),
  handlers: [] as (() => void)[],
  onConnectorState: vi.fn(async (h: () => void) => {
    api.handlers.push(h);
    return () => {
      api.handlers = api.handlers.filter((x) => x !== h);
    };
  }),
}));
vi.mock("../lib/api", () => ({ api }));

const OFF = { state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] };
const ON = { state: "running", setup: { state: "installed", running: true, unit_problem: null }, source: "installed_unit", notes: [] };
const REFUSED = { code: "service_calls_pending", params: { limit: 2 } };

let mounted: Record<string, unknown>[] = [];
beforeEach(() => {
  vi.useFakeTimers();
  api.handlers = [];
  api.connectorState.mockReset().mockResolvedValue(OFF);
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
  vi.useRealTimers();
});

async function settle() {
  for (let i = 0; i < 20; i++) {
    await Promise.resolve();
    flushSync();
  }
}
const text = (id: string) =>
  document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)?.textContent?.replace(/\s+/g, " ").trim() ?? "";
const fire = async () => {
  for (const h of [...api.handlers]) h();
  await settle();
};
const wait = async (ms: number) => {
  await vi.advanceTimersByTimeAsync(ms);
  await settle();
};
// The window's reads: the state the tray reads, refused while the read places are taken.
const reads = (): MyAgentReads => ({
  running: async () => (await api.connectorState()).state === "running",
  setUpOff: async () => (await api.connectorState()).state === "disabled",
  detect: async () => ({ found: [], existing: null }),
});

describe("a refused re-read does not keep an old off", () => {
  it("the switch flips to on once the refused re-read is tried again", async () => {
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn: () => {}, read: api.connectorState } }));
    await settle();
    expect(text("sharing-switch-line")).toBe(OFF_LINE);
    // Sharing came on; the event's re-read is refused, the next read answers.
    api.connectorState.mockRejectedValueOnce(REFUSED).mockResolvedValue(ON);
    await fire();
    expect(text("sharing-switch-line")).toBe(OFF_LINE);
    await wait(REREAD_AFTER_MS);
    expect(text("sharing-switch-line")).toBe(ON_LINE);
  });

  it("My agent turns to on once the refused re-read is tried again", async () => {
    mounted.push(
      mount(MyAgentStart, {
        target: document.body,
        props: { platform: "mac", backend: "relay", onHandOver: () => {}, reads: reads(), anybody: async () => true, openFirst: async () => true, openTurnOn: async () => {}, openOffers: async () => {} },
      }),
    );
    await settle();
    expect(document.body.querySelector('[data-testid="my-agent-off"]')).not.toBeNull();
    api.connectorState.mockRejectedValueOnce(REFUSED).mockResolvedValue(ON);
    await fire();
    await wait(REREAD_AFTER_MS);
    expect(document.body.querySelector('[data-testid="my-agent-off"]')).toBeNull();
    expect(text("sharing-switch-line")).toBe(ON_LINE);
  });

  it("stops after its tries while every read is refused, a new event gives them back, and destroy ends them", async () => {
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn: () => {}, read: api.connectorState } }));
    await settle();
    api.connectorState.mockClear().mockRejectedValue(REFUSED);
    await fire();
    for (let i = 0; i < REREAD_TRIES + 3; i++) await wait(REREAD_AFTER_MS);
    // C94 (#1874) also reads every 30 s (`LOOK_EVERY_MS` in SharingSwitch): those reads are not tries.
    const timed = Math.floor(((REREAD_TRIES + 3) * REREAD_AFTER_MS) / 30_000);
    expect(api.connectorState).toHaveBeenCalledTimes(1 + REREAD_TRIES + timed);
    expect(text("sharing-switch-line")).toBe(OFF_LINE);

    // A new event gives the tries back: it reads, and its refused read is tried again.
    await fire();
    expect(api.connectorState).toHaveBeenCalledTimes(2 + REREAD_TRIES + timed);
    await wait(REREAD_AFTER_MS);
    expect(api.connectorState).toHaveBeenCalledTimes(3 + REREAD_TRIES + timed);

    // The end of the screen stops any try.
    flushSync(() => void unmount(mounted.pop()!));
    const before = api.connectorState.mock.calls.length;
    await wait(REREAD_AFTER_MS * 3);
    expect(api.connectorState.mock.calls.length).toBe(before);
  });
});
