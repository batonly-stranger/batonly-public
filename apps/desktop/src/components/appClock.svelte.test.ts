// @vitest-environment happy-dom
//
// The window's clock banner (U-22): one alert, re-read on `status-updated`.
import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import type { api as realApi } from "../lib/api";
import { kept } from "../lib/kept";

type Name = keyof typeof realApi;
const api = vi.hoisted(() => {
  const made: Record<string, Mock> = {};
  return new Proxy(made, {
    get(target, key: string) {
      target[key] ??= vi.fn();
      return target[key];
    },
  }) as unknown as Record<Name, Mock>;
});
vi.mock("../lib/api", () => ({ api }));

import App from "../App.svelte";

const handlers: Partial<Record<Name, (payload: never) => void>> = {};
const LISTENERS: Name[] = [
  "onTaskUpdated", "onAgentsChanged", "onPeersChanged", "onReverifyChanged", "onUpdateAvailable", "onPairLink", "onOwnLink",
  "onOpenTarget", "onBackgroundNote", "onApprovalsUpdated", "onStatusChanged", "onPairingChanged",
  "onConnectorActivity",
  "onConnectorPeers",
  "onConnectorNotices",
];
let app: Record<string, unknown> | null = null;

async function settle() {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
}
const alerts = () => [...document.body.querySelectorAll('[role="alert"]')];
const clock = () => document.body.querySelector('[data-testid="clock-banner"]');

beforeEach(() => {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) { this.setAttribute("open", ""); };
  proto.close = function (this: HTMLDialogElement) { this.removeAttribute("open"); };
  localStorage.clear();
  kept.clear();
  for (const f of Object.values(api)) f.mockReset();
  for (const name of LISTENERS) {
    api[name].mockImplementation((h: (payload: never) => void) => {
      handlers[name] = h;
      return Promise.resolve(() => {});
    });
  }
  for (const n of ["agents", "peers", "reverifications", "tasks"] as Name[]) api[n].mockResolvedValue([]);
  for (const n of ["takePairLink", "updateCheck", "takeOpenTarget", "pairingState", "pairingQr", "pairLinkRelay", "explainReason"] as Name[]) api[n].mockResolvedValue(null);
  api.billingStatus.mockResolvedValue({ needed: false, state: "not_set", last4: null, problem: null, exposed_dir: null });
  api.approvals.mockResolvedValue({ available: false, running: false, problem: null, items: [] });
  api.appInfo.mockResolvedValue({ version: "0.1.0", backend: "relay", results_dir: "/tmp/batonly" });
  api.warnings.mockResolvedValue(ok());
});
afterEach(() => {
  if (app) void unmount(app);
  app = null;
  document.body.innerHTML = "";
});

const ok = (lines: string[] = [], clock_off = false) => ({ lines, clock_off });

async function openApp() {
  app = mount(App, { target: document.body });
  flushSync();
  await settle();
}

describe("B's own link opened on B's computer (G9)", () => {
  it("is refused with plain words, and the note can be dismissed", async () => {
    await openApp();
    expect(document.body.querySelector('[data-testid="own-link-note"]')).toBeNull();
    handlers.onOwnLink?.(undefined as never);
    await settle();
    const note = document.body.querySelector('[data-testid="own-link-note"]');
    expect(note?.textContent).toContain("made for someone else");
    expect(note?.textContent).not.toContain("batonly://");
    (note?.querySelector("button") as HTMLButtonElement).click();
    await settle();
    expect(document.body.querySelector('[data-testid="own-link-note"]')).toBeNull();
  });
});

describe("a real link taken after the own-link note (G9c)", () => {
  it("clears the note", async () => {
    await openApp();
    handlers.onOwnLink?.(undefined as never);
    await settle();
    expect(document.body.querySelector('[data-testid="own-link-note"]')).not.toBeNull();
    api.takePairLink.mockResolvedValueOnce("batonly://pair#OTHERS");
    handlers.onPairLink?.(undefined as never);
    await settle();
    expect(document.body.querySelector('[data-testid="own-link-note"]')).toBeNull();
  });
});

describe("the window's clock banner", () => {
  const ONE_RELAY = "Can't reach the relay (network). Retrying…";

  it("shows exactly one alert when the clock is off (the line is not among the lines)", async () => {
    api.warnings.mockResolvedValue(ok([], true));
    await openApp();
    expect(clock()).not.toBeNull();
    expect(alerts().length).toBe(1);
  });

  it("keeps other warnings beside the banner: the banner plus each line, no repeats", async () => {
    api.warnings.mockResolvedValue(ok([ONE_RELAY], true));
    await openApp();
    expect(alerts().length).toBe(2);
    expect(clock()).not.toBeNull();
  });

  it("re-reads on status-updated and clears when the clock is right", async () => {
    api.warnings.mockResolvedValue(ok([], true));
    await openApp();
    api.warnings.mockResolvedValue(ok());
    handlers.onStatusChanged!(undefined as never);
    await settle();
    expect(clock()).toBeNull();
    expect(alerts().length).toBe(0);
    api.warnings.mockResolvedValue(ok([], true));
    handlers.onStatusChanged!(undefined as never);
    await settle();
    expect(alerts().length).toBe(1);
  });

  it("a failed read keeps the last answer whole: still one alert, never none, never two", async () => {
    api.warnings.mockResolvedValue(ok([], true));
    await openApp();
    api.warnings.mockRejectedValue(new Error("no"));
    handlers.onStatusChanged!(undefined as never);
    await settle();
    expect(clock()).not.toBeNull();
    expect(alerts().length).toBe(1);
  });

  it("a task update that re-reads warnings after the clock flips on, before status-updated: one alert", async () => {
    await openApp();
    expect(alerts().length).toBe(0);
    api.warnings.mockResolvedValue(ok([], true));
    handlers.onTaskUpdated!({ local_id: "x" } as never);
    await settle();
    expect(alerts().length).toBe(1);
  });

  it("a task update after the clock flips back, before status-updated: no stale banner plus line", async () => {
    api.warnings.mockResolvedValue(ok([], true));
    await openApp();
    api.warnings.mockResolvedValue(ok());
    handlers.onTaskUpdated!({ local_id: "x" } as never);
    await settle();
    expect(alerts().length).toBe(0);
  });

  it("a slower older answer cannot bring back a banner the newest one cleared", async () => {
    await openApp();
    let slow: (v: unknown) => void = () => {};
    api.warnings.mockReturnValueOnce(new Promise((r) => (slow = r)));
    handlers.onStatusChanged!(undefined as never);
    api.warnings.mockResolvedValue(ok());
    handlers.onStatusChanged!(undefined as never);
    await settle();
    slow(ok([], true));
    await settle();
    expect(alerts().length).toBe(0);
  });
});
