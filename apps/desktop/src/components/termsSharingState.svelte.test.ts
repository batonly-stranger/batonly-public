// @vitest-environment happy-dom
//
// #1482: Settings, Sharing says whether sharing is on, not running or off, from the
// same reading as the tray's line.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  api: { connectorState: vi.fn(), connectorTurnOff: vi.fn(), connectorStartError: vi.fn() },
}));

import { api } from "../lib/api";
import TermsSharing from "./TermsSharing.svelte";

const mocked = vi.mocked(api);
let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 5; i++) await Promise.resolve();
  flushSync();
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const installed = (running: boolean) => ({ state: "x", setup: { state: "installed", running, unit_problem: null }, source: "installed_unit", notes: [] });

async function open(st: unknown, settings = true) {
  mocked.connectorState.mockResolvedValue(st as never);
  mounted.push(mount(TermsSharing, { target: document.body, props: { settings } }));
  await settle();
}

beforeEach(() => vi.clearAllMocks());
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

describe("the state line under Settings, Sharing (#1482)", () => {
  it.each([
    ["running", { ...installed(true), state: "running" }, "Sharing is on.", true],
    ["set up and switched on, but not running", { ...installed(false), state: "installed_stopped" }, "Sharing isn't working", true],
    ["switched off but set up", { state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] }, "Sharing is off. Nobody can pass you a card until you turn it on.", false],
    ["never set up", { state: "not_set_up", setup: null, source: null, notes: [] }, "Sharing is off. Nobody can pass you a card until you turn it on.", false],
  ])("says %s", async (_n, st, words, offered) => {
    await open(st);
    // #1451: "not running" is a box with its cause and its fix, never the bare line.
    expect(q("sharing-state")?.textContent).toContain(words);
    // #1498: turn off is offered for on and not running, never under "Sharing is off", as in the tray.
    expect(q("terms-sharing-intro") !== null).toBe(offered);
    expect(q("terms-sharing-off") !== null).toBe(offered);
  });

  it("#1451: not running names the cause the connector gave, and the fix is the button", async () => {
    mocked.connectorStartError.mockResolvedValue({ code: "openclaw_config_missing" } as never);
    await open({ ...installed(false), state: "installed_stopped" });
    expect(q("sharing-state-cause")?.textContent).toContain("until OpenClaw is set up");
    expect(q("sharing-state")?.textContent).not.toContain("Sharing is not running");
    expect(q("sharing-state-fix")?.textContent).toBe("Check again");
    // The check again looks again.
    mocked.connectorState.mockClear();
    q("sharing-state-fix")!.click();
    await settle();
    expect(mocked.connectorState).toHaveBeenCalled();
  });

  it("#1451: not running with no cause read says so and offers Copy details", async () => {
    mocked.connectorStartError.mockResolvedValue(null as never);
    await open({ ...installed(false), state: "installed_stopped" });
    expect(q("sharing-state-cause")?.textContent).toContain("can't tell why");
    expect(q("sharing-state-copy")).not.toBeNull();
  });

  // C52 (Dee, 15 Dec): where the tray says "Sharing isn't working" and its "See why…" opens this page.
  it("says it can't tell, with Check again and Copy details, where the state can't be read", async () => {
    const remount = async () => {
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
      mounted.push(mount(TermsSharing, { target: document.body, props: { settings: true } }));
      await settle();
    };
    const saysCantTell = () => {
      expect(q("sharing-state")?.textContent).toContain("Sharing isn't working");
      expect(q("sharing-state-cause")?.textContent).toBe("Batonly can't tell whether sharing is on.");
      expect(q("sharing-state-fix")?.textContent).toBe("Check again");
      expect(q("sharing-state-copy")).not.toBeNull();
      // Not the not-running sentence.
      expect(q("sharing-state")?.textContent).not.toContain("isn't running");
    };
    await open({ state: "connect_failed", setup: null, source: "default", notes: [] });
    saysCantTell();
    mocked.connectorState.mockRejectedValue({ code: "service_call_timeout" });
    await remount();
    saysCantTell();
    // Check again looks again, and a state that reads replaces it.
    mocked.connectorState.mockResolvedValue({ ...installed(true), state: "running" } as never);
    q("sharing-state-fix")!.click();
    await settle();
    expect(q("sharing-state")?.textContent).toBe("Sharing is on.");
    // No connector to ask (the tray says nothing either): nothing.
    mocked.connectorState.mockRejectedValue({ code: "no_connector" });
    await remount();
    expect(q("sharing-state")).toBeNull();
  });

  it("is not shown on the terms screen", async () => {
    await open({ ...installed(false), state: "installed_stopped" }, false);
    expect(q("sharing-state")).toBeNull();
  });

  it("changes to the new state after turning off", async () => {
    mocked.connectorTurnOff.mockResolvedValue({ action: "disabled" } as never);
    await open({ ...installed(true), state: "running" });
    expect(q("sharing-state")?.textContent).toBe("Sharing is on.");
    mocked.connectorState.mockResolvedValue({ state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] } as never);
    q("terms-sharing-off")!.click();
    await settle();
    expect(q("sharing-state")?.textContent).toBe("Sharing is off. Nobody can pass you a card until you turn it on.");
    // #1498: once off, the button and its sentence go; what was done is still said.
    expect(q("terms-sharing-off")).toBeNull();
    expect(q("terms-sharing-intro")).toBeNull();
    expect(q("terms-sharing-said")).not.toBeNull();
  });

  it("keeps the terms screen's Remove button for a switched-off task", async () => {
    await open({ state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] }, false);
    expect(q("terms-sharing-remove")).not.toBeNull();
  });
});
