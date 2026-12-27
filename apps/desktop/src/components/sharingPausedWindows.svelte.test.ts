// @vitest-environment happy-dom
//
// C61 (#1462): while sharing runs, the lockdown starts refusing (OpenClaw memory dreaming turned back on by hand).
// Every window that reads the sharing state says "Sharing is paused." with Dee's cause and step, never "Sharing is
// on." and never "Sharing isn't working.": the switch (Settings, Sharing and "My agent") and "Share an agent"
// opened on sharing that runs (ShareAgain). Once the cause is gone they say "Sharing is on." again.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import SharingSwitch from "./SharingSwitch.svelte";
import ShareAgain from "./ShareAgain.svelte";
import { NOT_WORKING_LINE, ON_LINE } from "../lib/sharingSwitch";
import { shareFlowApi } from "../lib/shareFlowApi";

const api = vi.hoisted(() => ({
  connectorState: vi.fn(),
  connectorTurnOff: vi.fn(),
  connectorStartError: vi.fn(async () => null),
  shareOpenclawPutBackFailed: vi.fn(async () => ({ failed: false })),
  connectorPeers: vi.fn(async () => ({ peers: [] })),
  connectorGrants: vi.fn(async () => ({ grants: [] })),
  handlers: [] as (() => void)[],
  onConnectorState: vi.fn(async (h: () => void) => {
    api.handlers.push(h);
    return () => {
      api.handlers = api.handlers.filter((x) => x !== h);
    };
  }),
}));
vi.mock("../lib/api", () => ({ api }));

const unit = { state: "installed", running: true, unit_problem: null };
const running = (paused: string | null) => ({
  state: "running",
  restart_needed: false,
  unit_problem: null,
  paused,
  setup: unit,
  source: "installed_unit",
  notes: [],
});
const SWITCH_CAUSE = "A setting that Batonly turns off in OpenClaw while you share was turned back on.";

let mounted: Record<string, unknown>[] = [];
beforeEach(() => {
  api.handlers = [];
  api.connectorState.mockReset().mockResolvedValue(running(null));
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
  };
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
const text = (id: string) =>
  document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)?.textContent?.replace(/\s+/g, " ").trim() ?? "";
const fire = async (state: unknown) => {
  api.connectorState.mockResolvedValue(state);
  for (const h of [...api.handlers]) h();
  await settle();
};

describe("the switch while sharing is paused", () => {
  it("says paused with the cause and step, keeps turning off, and says on again once the switch is off", async () => {
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn: () => {}, read: api.connectorState } }));
    await settle();
    expect(text("sharing-switch-line")).toBe(ON_LINE);

    await fire(running("runtime_setting_on"));
    expect(text("sharing-switch-line")).toBe("Sharing is paused.");
    expect(text("sharing-switch-line")).not.toBe(NOT_WORKING_LINE);
    expect(text("sharing-paused-cause")).toBe(SWITCH_CAUSE);
    expect(text("sharing-paused-step")).toContain("Turn sharing off and on again");
    expect(document.body.querySelector('[data-testid="sharing-switch-off"]')).not.toBeNull();
    expect(document.body.textContent).not.toContain("Check again");

    await fire(running(null));
    expect(text("sharing-switch-line")).toBe(ON_LINE);
    expect(document.body.querySelector('[data-testid="sharing-paused"]')).toBeNull();
  });

  it("says paused with no box for a cause with no words yet", async () => {
    api.connectorState.mockResolvedValue(running("runtime_config_changed"));
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn: () => {}, read: api.connectorState } }));
    await settle();
    expect(text("sharing-switch-line")).toBe("Sharing is paused.");
    expect(document.body.querySelector('[data-testid="sharing-paused"]')).toBeNull();
  });
});

describe("Share an agent, opened on sharing that runs, while sharing is paused", () => {
  it("reads paused, never on", async () => {
    api.connectorState.mockResolvedValue(running("runtime_setting_on"));
    expect(await shareFlowApi.sharing()).toBe("paused");
    expect(await shareFlowApi.pausedCause()).toBe("runtime_setting_on");
    api.connectorState.mockResolvedValue(running(null));
    expect(await shareFlowApi.sharing()).toBe("on");
    expect(await shareFlowApi.pausedCause()).toBeNull();
  });

  it("says paused with the cause and step, not Sharing is on", async () => {
    api.connectorState.mockResolvedValue(running("runtime_setting_on"));
    mounted.push(mount(ShareAgain, { target: document.body, props: { onClose: vi.fn(), on: true } }));
    await settle();
    expect(document.body.querySelector("#again-title")?.textContent).toBe("Sharing is paused.");
    expect(document.body.textContent).not.toContain("Sharing is on");
    expect(text("sharing-paused-cause")).toBe(SWITCH_CAUSE);
    expect(text("sharing-paused-step")).toContain("Turn sharing off and on again");
  });
});
