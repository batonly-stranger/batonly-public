// @vitest-environment happy-dom
//
// C108 (#1869): the switch's "Turn sharing on" goes to the `sharing` window with Rust's question already up
// (`turn_on_ask`) wherever turning on sets sharing up or installs the service; a service installed and only switched
// off keeps today's turn-on (one yes already, Dee: out of scope).
import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  connectorState: vi.fn(),
  connectorTurnOff: vi.fn(),
  connectorStartError: vi.fn(async () => null),
  shareOpenclawPutBackFailed: vi.fn(async () => ({ failed: false })),
  sharingOpen: vi.fn(async () => {}),
}));
vi.mock("../lib/api", () => ({ api }));

import SharingSwitch from "./SharingSwitch.svelte";
import { installsOnTurnOn } from "../lib/shareFlow";

let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
};
beforeEach(() => vi.clearAllMocks());
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

const NEVER = { state: "not_set_up", setup: null, source: null, notes: [] };
const REMOVED = { state: "not_installed", reason: "absent", setup: { state: "not_installed", reason: "absent" }, source: "default", notes: [] };
const OFF = { state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] };
const OFF_REWRITE = { ...OFF, unit_problem: "changed" };

async function pressTurnOn(st: unknown) {
  api.connectorState.mockResolvedValue(st);
  const onTurnOn = vi.fn();
  mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn } }));
  await settle();
  const b = [...document.body.querySelectorAll("button")].find((x) => x.textContent?.trim() === "Turn sharing on");
  if (!b) throw new Error("no Turn sharing on");
  b.click();
  await settle();
  return onTurnOn;
}

describe("Turn sharing on, one press", () => {
  it.each([
    ["never set up", NEVER],
    ["set up and taken off this computer (installs)", REMOVED],
    ["switched off with a service to write again (installs)", OFF_REWRITE],
  ])("%s: the sharing window with the question up", async (_, st) => {
    const onTurnOn = await pressTurnOn(st);
    expect(api.sharingOpen).toHaveBeenCalledWith("turn_on_ask");
    expect(onTurnOn).not.toHaveBeenCalled();
  });

  it("installed and only switched off: today's turn-on, nothing opened", async () => {
    const onTurnOn = await pressTurnOn(OFF);
    expect(onTurnOn).toHaveBeenCalledTimes(1);
    expect(api.sharingOpen).not.toHaveBeenCalled();
  });

  it("reads installs as Rust does", () => {
    expect(installsOnTurnOn(null)).toBe(false);
    expect(installsOnTurnOn({ state: "not_installed", reason: "absent" })).toBe(true);
    expect(installsOnTurnOn({ state: "not_installed", reason: "other_folder" })).toBe(false);
    expect(installsOnTurnOn({ state: "disabled" })).toBe(false);
    expect(installsOnTurnOn({ state: "disabled", unit_problem: "x" })).toBe(true);
    expect(installsOnTurnOn({ state: "installed_stopped", unit_problem: "x" })).toBe(true);
    expect(installsOnTurnOn({ state: "running", unit_problem: "x" })).toBe(false);
  });
});
