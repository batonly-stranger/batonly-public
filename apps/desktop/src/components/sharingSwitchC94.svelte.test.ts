// @vitest-environment happy-dom
//
// C94 (#1802): "Sharing isn't working." on the switch (and so on "My agent", which shows it) when the copies for friends
// wait for OpenClaw, and when friends' copies would run on a key that is not an OpenRouter key. Dee's words, the same
// as the check's. The line goes by itself; a running service with no problem shows no line.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  connectorState: vi.fn(),
  connectorTurnOff: vi.fn(),
  connectorStartError: vi.fn(async (): Promise<unknown> => null),
  shareOpenclawPutBackFailed: vi.fn(async () => ({ failed: false })),
  sharingOpen: vi.fn(async () => {}),
  onConnectorState: vi.fn(async () => () => {}),
}));
vi.mock("../lib/api", () => ({ api }));

import SharingSwitch from "./SharingSwitch.svelte";
import { COPIES_WAITING_FIX } from "../lib/checkWords";

let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const text = (id: string) => q(id)?.textContent?.replace(/\s+/g, " ").trim() ?? "";

const WAITING_NOTE = { code: "copies_waiting_for_openclaw", params: {} };
const running = (notes: unknown[] = []) => ({ state: "running", restart_needed: false, unit_problem: null, setup: { state: "installed", running: true, unit_problem: null }, source: "installed_unit", notes });
const stopped = { state: "installed_stopped", unit_problem: null, last_exit: null, setup: { state: "installed", running: false, unit_problem: null }, source: "installed_unit", notes: [] };

const WAITING_CAUSE =
  "Sharing started before OpenClaw was ready, so the copies of your agent for your friends aren't in use. Your friends can't pass cards until they are.";
const OPENROUTER_CAUSE = "Sharing can't start with this AI key. Batonly needs an OpenRouter key for your friends' cards, and this key is for another service.";

async function open(st: unknown, props: Record<string, unknown> = {}) {
  api.connectorState.mockResolvedValue(st);
  mounted.push(mount(SharingSwitch, { target: document.body, props: { onChanged: vi.fn(), ...props } }));
  await settle();
}

beforeEach(() => {
  vi.clearAllMocks();
  api.connectorStartError.mockResolvedValue(null);
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
  vi.useRealTimers();
});

describe("copies waiting for OpenClaw", () => {
  it("says Sharing isn't working, with the cause and the fix in Dee's words", async () => {
    await open(running([WAITING_NOTE]));
    expect(text("sharing-switch-line")).toBe("Sharing isn't working.");
    expect(text("sharing-switch-cause-cause")).toBe(`${WAITING_CAUSE} ${COPIES_WAITING_FIX}`);
    expect(COPIES_WAITING_FIX).toContain("Run batonly connector service restart. Or, in the app, turn sharing off and then on again.");
  });

  it("goes by itself once the copies are in use", async () => {
    vi.useFakeTimers();
    api.connectorState.mockResolvedValue(running([WAITING_NOTE]));
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onChanged: vi.fn() } }));
    await settle();
    expect(text("sharing-switch-line")).toBe("Sharing isn't working.");
    // The connector's record is gone: the next look has no note. Nothing is pressed.
    api.connectorState.mockResolvedValue(running());
    await vi.advanceTimersByTimeAsync(30_000);
    await settle();
    expect(text("sharing-switch-line")).toBe("Sharing is on.");
    expect(q("sharing-switch-cause")).toBeNull();
  });

  it("shows no line for a running service with no problem", async () => {
    await open(running());
    expect(text("sharing-switch-line")).toBe("Sharing is on.");
    expect(q("sharing-switch-cause")).toBeNull();
  });
});

describe("a key that is not an OpenRouter key", () => {
  it("says Sharing isn't working, with Dee's cause and one button that opens the key box", async () => {
    api.connectorStartError.mockResolvedValue({ code: "copies_need_openrouter" });
    await open(stopped);
    expect(text("sharing-switch-line")).toBe("Sharing isn't working.");
    expect(text("sharing-switch-cause-cause")).toBe(OPENROUTER_CAUSE);
    expect(text("sharing-switch-cause-fix")).toBe("Add an OpenRouter key.");
    q("sharing-switch-cause-fix")!.click();
    await settle();
    expect(api.sharingOpen).toHaveBeenCalledWith("ai_key_change");
  });

  it("is said too while the system keeps restarting the refused service (it reads as starting)", async () => {
    api.connectorStartError.mockResolvedValue({ code: "copies_need_openrouter" });
    await open({ ...running(), state: "starting" });
    expect(text("sharing-switch-line")).toBe("Sharing isn't working.");
    expect(text("sharing-switch-cause-fix")).toBe("Add an OpenRouter key.");
  });

  it("goes by itself once a key is saved and sharing runs", async () => {
    api.connectorStartError.mockResolvedValue({ code: "copies_need_openrouter" });
    vi.useFakeTimers();
    api.connectorState.mockResolvedValue(stopped);
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onChanged: vi.fn() } }));
    await settle();
    expect(q("sharing-switch-cause")).not.toBeNull();
    api.connectorState.mockResolvedValue(running());
    await vi.advanceTimersByTimeAsync(30_000);
    await settle();
    expect(text("sharing-switch-line")).toBe("Sharing is on.");
  });
});
