// @vitest-environment happy-dom
//
// C61 (#1462): while sharing runs, the lockdown starts refusing (a switch such as OpenClaw memory dreaming turned
// back on by hand): Settings, Sharing says "Sharing is paused." with the cause and the step under it (Dee's words),
// follows the connector's state as it changes, and says "Sharing is on." again once the cause is gone.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

let stateHandler: ((s: unknown) => void) | null = null;
vi.mock("../lib/api", () => ({
  api: {
    connectorState: vi.fn(),
    connectorTurnOff: vi.fn(),
    onConnectorState: vi.fn((h: (s: unknown) => void) => {
      stateHandler = h;
      return Promise.resolve(() => {
        stateHandler = null;
      });
    }),
  },
}));

import { api } from "../lib/api";
import { pausedWords, sharingState } from "../lib/shareFlow";
import TermsSharing from "./TermsSharing.svelte";

const mocked = vi.mocked(api);
let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 5; i++) await Promise.resolve();
  flushSync();
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const running = (paused: string | null) => ({
  state: "running",
  restart_needed: false,
  unit_problem: null,
  paused,
  setup: { state: "installed", running: true, unit_problem: null },
  source: "installed_unit",
  notes: [],
});

beforeEach(() => {
  vi.clearAllMocks();
  stateHandler = null;
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

describe("sharing paused while it runs (C61)", () => {
  it("reads running with a cause as paused", () => {
    expect(sharingState(running("runtime_setting_on"))).toBe("paused");
    expect(sharingState(running(null))).toBe("on");
  });

  it("has Dee's words for the switch, the entry and the release, and none yet for the rest", () => {
    expect(pausedWords("runtime_setting_on")).toEqual({
      cause: "A setting that Batonly turns off in OpenClaw while you share was turned back on.",
      step: "Turn sharing off and on again so Batonly turns it off again. If it still happens, tell us with “Send feedback” in Settings.",
    });
    expect(pausedWords("runtime_entry_changed")?.cause).toBe("OpenClaw has a setting on the agent Batonly shares that Batonly didn't put there.");
    expect(pausedWords("runtime_release_unreviewed")).toEqual({
      cause: "OpenClaw was updated to a version Batonly hasn't checked yet.",
      step: "Sharing goes on once you update Batonly to a version that supports it.",
    });
    expect(pausedWords("runtime_config_changed")).toBeNull();
    expect(pausedWords(null)).toBeNull();
  });

  it("shows the pause when it comes, with no card and no reopening, and goes on when the switch is off", async () => {
    mocked.connectorState.mockResolvedValue(running(null) as never);
    mounted.push(mount(TermsSharing, { target: document.body, props: { settings: true } }));
    await settle();
    expect(q("sharing-state")?.textContent).toBe("Sharing is on.");
    expect(q("sharing-paused")).toBeNull();

    // The switch is turned on by hand: the connector's state changes.
    mocked.connectorState.mockResolvedValue(running("runtime_setting_on") as never);
    stateHandler?.(running("runtime_setting_on"));
    await settle();
    expect(q("sharing-state")?.textContent).toBe("Sharing is paused.");
    expect(q("sharing-paused-cause")?.textContent).toBe("A setting that Batonly turns off in OpenClaw while you share was turned back on.");
    expect(q("sharing-paused-step")?.textContent).toContain("Turn sharing off and on again");
    // Turning off stays offered while paused.
    expect(q("terms-sharing-off")).not.toBeNull();

    // Off again: sharing goes on.
    mocked.connectorState.mockResolvedValue(running(null) as never);
    stateHandler?.(running(null));
    await settle();
    expect(q("sharing-state")?.textContent).toBe("Sharing is on.");
    expect(q("sharing-paused")).toBeNull();
  });

  it("says paused with no box for a cause with no words yet", async () => {
    mocked.connectorState.mockResolvedValue(running("runtime_config_changed") as never);
    mounted.push(mount(TermsSharing, { target: document.body, props: { settings: true } }));
    await settle();
    expect(q("sharing-state")?.textContent).toBe("Sharing is paused.");
    expect(q("sharing-paused")).toBeNull();
  });
});
