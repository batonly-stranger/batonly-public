// @vitest-environment happy-dom
//
// C106 (Petra, #1853; Tess, Mac, PR 1902 build 87425bbe, 17 Dec): while the connector is starting (waiting on the
// keychain prompt), the main window said "Sharing is on." about a minute before the tray, which still said "Sharing is
// starting". The window now says what the tray says, and "Sharing is on." only once the connector runs; a start that
// fails or a prompt that is denied never says on.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import MyAgentStart from "./MyAgentStart.svelte";
import SharingSwitch from "./SharingSwitch.svelte";
import TermsSharing from "./TermsSharing.svelte";
import { NOT_WORKING_LINE, ON_LINE, STARTING_LINE } from "../lib/sharingSwitch";
import { showsSharing, canSetUpAgain, SHARING_WATCH, troubleOf } from "../lib/shareFlow";
import { shareFlowApi } from "../lib/shareFlowApi";
import { GATEWAY_NOTE } from "../lib/gatewayLine";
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

const unit = (running: boolean) => ({ state: "installed", running, unit_problem: null });
const STARTING = { state: "starting", setup: unit(true), source: "installed_unit", notes: [] };
const RUNNING = { state: "running", setup: unit(true), source: "installed_unit", notes: [] };
// The start failed, or the keychain prompt was denied: the connector exited, the task stays switched on.
// Windows (Tess, 1902 and 232 MSIs): the sign-in task runs, its socket does not answer yet.
const NOT_UP_YET = { state: "connect_failed", setup: unit(true), source: "installed_unit", notes: [] };
// The socket can't be reached and the service manager does not say the task runs: that is not a start.
const CANT_TELL = { state: "connect_failed", setup: unit(false), source: "installed_unit", notes: [] };
const OFF = { state: "disabled", setup: { state: "disabled" }, source: "installed_unit", notes: [] };
const STOPPED = { state: "installed_stopped", setup: unit(false), source: "installed_unit", notes: [] };

let mounted: Record<string, unknown>[] = [];
// Every state line the switch has shown, in order.
let lines: string[] = [];
beforeEach(() => {
  vi.useRealTimers();
  api.handlers = [];
  lines = [];
  api.connectorState.mockReset().mockResolvedValue(STARTING);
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
  const line = text("sharing-switch-line");
  if (line && lines[lines.length - 1] !== line) lines.push(line);
}
const text = (id: string) =>
  document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)?.textContent?.replace(/\s+/g, " ").trim() ?? "";
const fire = async (state: unknown) => {
  api.connectorState.mockResolvedValue(state);
  for (const h of [...api.handlers]) h();
  await settle();
};

describe("the switch while the connector starts", () => {
  it("says starting, as the tray does, and on only once the connector runs", async () => {
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn: () => {}, read: api.connectorState } }));
    await settle();
    expect(text("sharing-switch-line")).toBe(STARTING_LINE);
    expect(STARTING_LINE).toBe("Sharing is starting.");
    await fire(RUNNING);
    expect(text("sharing-switch-line")).toBe(ON_LINE);
    expect(lines).toEqual([STARTING_LINE, ON_LINE]);
  });

  it("never says on when the start fails or the keychain prompt is denied", async () => {
    mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn: () => {}, read: api.connectorState } }));
    await settle();
    await fire(STOPPED);
    expect(text("sharing-switch-line")).toBe(NOT_WORKING_LINE);
    expect(lines).toEqual([STARTING_LINE, NOT_WORKING_LINE]);
    expect(lines).not.toContain(ON_LINE);
  });

  it("My agent shows the starting line, not on, while the connector waits", async () => {
    const reads: MyAgentReads = {
      running: async () => showsSharing(await api.connectorState()),
      setUpOff: async () => canSetUpAgain(await api.connectorState()),
      detect: async () => ({ found: [], existing: null }),
    };
    mounted.push(
      mount(MyAgentStart, {
        target: document.body,
        props: { platform: "mac", backend: "relay", onHandOver: () => {}, reads, anybody: async () => true, openFirst: async () => true, openTurnOn: async () => {}, openOffers: async () => {} },
      }),
    );
    await settle();
    await settle();
    expect(text("sharing-switch-line")).toBe(STARTING_LINE);
    await fire(STOPPED);
    await settle();
    expect(lines).not.toContain(ON_LINE);
    await fire(RUNNING);
    await settle();
    expect(text("sharing-switch-line")).toBe(ON_LINE);
  });
});

describe("the Settings state line while the connector starts", () => {
  it("says starting, then on once it runs; never on for a start that stopped", async () => {
    mounted.push(mount(TermsSharing, { target: document.body, props: { settings: true } }));
    await settle();
    expect(text("sharing-state")).toBe(STARTING_LINE);
    for (const c of mounted) void unmount(c);
    mounted = [];
    api.connectorState.mockResolvedValue(RUNNING);
    mounted.push(mount(TermsSharing, { target: document.body, props: { settings: true } }));
    await settle();
    expect(text("sharing-state")).toBe(ON_LINE);
    for (const c of mounted) void unmount(c);
    mounted = [];
    api.connectorState.mockResolvedValue(STOPPED);
    mounted.push(mount(TermsSharing, { target: document.body, props: { settings: true } }));
    await settle();
    expect(document.body.textContent).not.toContain(ON_LINE);
  });
});

const showSwitch = () => mounted.push(mount(SharingSwitch, { target: document.body, props: { onTurnOn: () => {}, read: api.connectorState } }));

describe("Windows: the task runs, its socket is not up yet (C106, Petra's Must)", () => {
  it("right after the app starts: starting, never isn't working; on once it runs", async () => {
    api.connectorState.mockResolvedValue(NOT_UP_YET);
    showSwitch();
    await settle();
    expect(text("sharing-switch-line")).toBe(STARTING_LINE);
    await fire(NOT_UP_YET);
    await fire(RUNNING);
    expect(lines).toEqual([STARTING_LINE, ON_LINE]);
    expect(lines).not.toContain(NOT_WORKING_LINE);
  });

  it("right after Turn sharing on: from off to starting to on, never isn't working", async () => {
    api.connectorState.mockResolvedValue(OFF);
    showSwitch();
    await settle();
    await fire(NOT_UP_YET);
    expect(text("sharing-switch-line")).toBe(STARTING_LINE);
    await fire(RUNNING);
    expect(lines.slice(1)).toEqual([STARTING_LINE, ON_LINE]);
  });

  it("a start that never comes up says isn't working after the start watch, never on", async () => {
    vi.useFakeTimers();
    api.connectorState.mockResolvedValue(NOT_UP_YET);
    showSwitch();
    await settle();
    expect(text("sharing-switch-line")).toBe(STARTING_LINE);
    vi.setSystemTime(Date.now() + SHARING_WATCH.forMs);
    await fire(NOT_UP_YET);
    expect(text("sharing-switch-line")).toBe(NOT_WORKING_LINE);
    expect(lines).not.toContain(ON_LINE);
  });

  it("a socket that can't be reached while no task runs is not a start", async () => {
    api.connectorState.mockResolvedValue(CANT_TELL);
    showSwitch();
    await settle();
    expect(text("sharing-switch-line")).toBe(NOT_WORKING_LINE);
  });

  it("Settings says starting, and the Turn sharing on screen reads it as starting, not state unknown", async () => {
    api.connectorState.mockResolvedValue(NOT_UP_YET);
    mounted.push(mount(TermsSharing, { target: document.body, props: { settings: true } }));
    await settle();
    expect(text("sharing-state")).toBe(STARTING_LINE);
    expect(await shareFlowApi.sharing()).toBe("starting");
    expect(troubleOf(NOT_UP_YET)).toBeNull();
    expect(showsSharing(NOT_UP_YET)).toBe(true);
    // Unchanged where no task runs.
    expect(troubleOf(CANT_TELL)).toBe("unknown");
  });
});

// Randy (PR 1909 review): the 2-minute clock moves only with a read that is shown, whichever line it gives.
describe("the start watch's clock (C106)", () => {
  it("an older look whose answer is dropped does not start the clock", async () => {
    vi.useFakeTimers();
    api.connectorState.mockResolvedValue(OFF);
    showSwitch();
    await settle();
    let slow: (v: unknown) => void = () => {};
    api.connectorState.mockImplementationOnce(() => new Promise((r) => (slow = r)));
    for (const h of [...api.handlers]) h();
    await fire(OFF);
    slow(NOT_UP_YET);
    await settle();
    expect(text("sharing-switch-line")).not.toBe(STARTING_LINE);
    // A later start, more than the watch after the dropped answer: it is starting, not "isn't working".
    vi.setSystemTime(Date.now() + SHARING_WATCH.forMs + 1);
    await fire(NOT_UP_YET);
    expect(text("sharing-switch-line")).toBe(STARTING_LINE);
  });

  it("a start that follows another state (the gateway line) starts its clock anew", async () => {
    vi.useFakeTimers();
    api.connectorState.mockResolvedValue(NOT_UP_YET);
    showSwitch();
    await settle();
    expect(text("sharing-switch-line")).toBe(STARTING_LINE);
    await fire({ ...RUNNING, notes: [{ code: GATEWAY_NOTE, params: {} }] });
    expect(text("sharing-switch-line")).not.toBe(STARTING_LINE);
    vi.setSystemTime(Date.now() + SHARING_WATCH.forMs + 1);
    await fire(NOT_UP_YET);
    expect(text("sharing-switch-line")).toBe(STARTING_LINE);
  });
});
