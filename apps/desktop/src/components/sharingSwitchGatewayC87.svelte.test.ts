// @vitest-environment happy-dom
//
// C87 (#1772): while OpenClaw's gateway has not answered for a while, the state line on "My agent" says so in place of
// "Sharing is on", with one button, "Check again"; with the friends' copies on it is the check's own sentence, without
// them the shortened one. It goes back by itself (no "fixed" message). Down past the wait, back up, a short gap (the
// wait is the connector's: no note before it), with and without copies.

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

let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const text = (id: string) => q(id)?.textContent?.replace(/\s+/g, " ").trim() ?? "";

const note = (copies: boolean) => ({ code: "openclaw_not_answering", params: { copies } });
const running = (notes: unknown[] = []) => ({ state: "running", restart_needed: false, unit_problem: null, setup: { state: "installed", running: true, unit_problem: null }, source: "installed_unit", notes });

// Dee's words, 17 Dec (the first is the doctor's line with its retry, C99).
const WITH_COPIES =
  "OpenClaw isn't answering, so the cards your friends pass wait until it does. If it was just started, it may still be starting: wait a moment, then check again. If it stays like this, start OpenClaw again. Batonly tries again by itself every 2 minutes.";
const NO_COPIES = "OpenClaw isn't answering. If it was just started, it may still be starting: wait a moment, then check again. If it stays like this, start OpenClaw again.";

async function open(st: unknown) {
  api.connectorState.mockResolvedValue(st);
  mounted.push(mount(SharingSwitch, { target: document.body, props: { onChanged: vi.fn() } }));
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

describe("OpenClaw's gateway does not answer", () => {
  it("with copies: Dee's sentence in place of Sharing is on, and one Check again button", async () => {
    await open(running([note(true)]));
    expect(text("sharing-switch-gateway")).toBe(WITH_COPIES);
    expect(q("sharing-switch-line")).toBeNull();
    expect(text("sharing-switch-gateway-check")).toBe("Check again");
  });

  it("without copies: the shortened sentence, no word of waiting cards or trying again", async () => {
    await open(running([note(false)]));
    expect(text("sharing-switch-gateway")).toBe(NO_COPIES);
    expect(text("sharing-switch-gateway")).not.toContain("wait until");
    expect(text("sharing-switch-gateway")).not.toContain("tries again");
  });

  it("a short gap: the connector gives no note before its wait, so the line stays Sharing is on", async () => {
    await open(running([]));
    expect(text("sharing-switch-line")).toBe("Sharing is on.");
    expect(q("sharing-switch-gateway")).toBeNull();
  });

  it("goes back by itself when the gateway answers: no fixed message, no press", async () => {
    vi.useFakeTimers();
    api.connectorState.mockResolvedValue(running([note(true)]));
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onChanged: vi.fn() } }));
    await settle();
    expect(q("sharing-switch-gateway")).not.toBeNull();
    api.connectorState.mockResolvedValue(running([]));
    await vi.advanceTimersByTimeAsync(31_000);
    await settle();
    expect(q("sharing-switch-gateway")).toBeNull();
    expect(text("sharing-switch-line")).toBe("Sharing is on.");
    expect(document.body.textContent).not.toMatch(/fixed|answering again|back/i);
  });

  it("Check again only reads again: no program is started, stopped or restarted", async () => {
    await open(running([note(true)]));
    api.connectorState.mockClear();
    q("sharing-switch-gateway-check")!.click();
    await settle();
    expect(api.connectorState).toHaveBeenCalledTimes(1);
    expect(api.connectorTurnOff).not.toHaveBeenCalled();
    expect(api.sharingOpen).not.toHaveBeenCalled();
  });

  it("only a running service gets the line", async () => {
    await open({ state: "installed_stopped", unit_problem: null, last_exit: null, setup: { state: "installed", running: false, unit_problem: null }, source: "installed_unit", notes: [note(true)] });
    expect(q("sharing-switch-gateway")).toBeNull();
  });
});
