// @vitest-environment happy-dom
//
// C106 (#1853; Petra's ruling; Tess, Mac, merge-train/235, 17 Dec): after the owner denies the connector's keychain
// prompt, the connector stops (it does not ask again every minute), and the main window says the start failed in
// Dee's words, with "Turn sharing on", the one way it asks again. A locked keychain is not said this way.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import SharingSwitch from "./SharingSwitch.svelte";
import { failureFor } from "../lib/failure";
import { NOT_WORKING_LINE, ON_LINE } from "../lib/sharingSwitch";

const api = vi.hoisted(() => ({
  connectorState: vi.fn(),
  connectorTurnOff: vi.fn(),
  connectorStartError: vi.fn(),
  shareOpenclawPutBackFailed: vi.fn(async () => ({ failed: false })),
  onConnectorState: vi.fn(async () => () => {}),
}));
vi.mock("../lib/api", () => ({ api }));

// Dee, 17 Dec, word for word ("batonly" in lower case, as the connector's prompt shows it).
const CAUSE = "Batonly couldn't open its keys, because your Mac was told not to let it use the keychain.";
const NEXT =
  "Press “Turn sharing on” again. When your Mac asks about batonly and the keychain, type your Mac password and press “Always Allow”.";

// The connector exited 0 after the denial: the task is switched on and not running.
const STOPPED = { state: "installed_stopped", setup: { state: "installed", running: false, unit_problem: null }, source: "installed_unit", notes: [] };

let mounted: Record<string, unknown>[] = [];
beforeEach(() => {
  api.connectorState.mockReset().mockResolvedValue(STOPPED);
  api.connectorStartError.mockReset().mockResolvedValue({ code: "key_store_canceled" });
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});
async function settle() {
  for (let i = 0; i < 20; i++) {
    await Promise.resolve();
    flushSync();
  }
}
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const text = (id: string) => q(id)?.textContent?.replace(/\s+/g, " ").trim() ?? "";

describe("a denied keychain prompt of the connector", () => {
  it("has Dee's words and the Turn sharing on button", () => {
    const f = failureFor("key_store_canceled");
    expect(f.title).toBe("Sharing couldn't start");
    expect(f.cause).toBe(`${CAUSE} ${NEXT}`);
    expect(f.fix).toEqual({ action: "turn_on", label: "Turn sharing on" });
    expect(f.unknown).toBe(false);
  });

  it("the main window says the start failed, never on, and its button turns sharing on", async () => {
    const onTurnOn = vi.fn();
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn, read: api.connectorState } }));
    await settle();
    expect(text("sharing-switch-line")).toBe(NOT_WORKING_LINE);
    expect(document.body.textContent).toContain(CAUSE);
    expect(document.body.textContent).toContain(NEXT);
    expect(document.body.textContent).not.toContain(ON_LINE);
    q("sharing-switch-cause-fix")!.click();
    await settle();
    expect(onTurnOn).toHaveBeenCalledTimes(1);
  });

  it("a locked keychain is not said as a denied prompt", async () => {
    api.connectorStartError.mockResolvedValue({ code: "other" });
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn: () => {}, read: api.connectorState } }));
    await settle();
    expect(document.body.textContent).not.toContain(CAUSE);
  });
});
