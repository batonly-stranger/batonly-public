// @vitest-environment happy-dom
//
// The line in Devices about this computer's own key change (U-35): read when Devices opens and when the key
// change sheet closes, and kept when a read fails. Through the real App with the Rust side (lib/api) replaced.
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
const click = async (label: string) => {
  const b = [...document.body.querySelectorAll("button")].find((x) => x.textContent?.trim().startsWith(label));
  expect(b, label).toBeTruthy();
  (b as HTMLButtonElement).click();
  await settle();
};
const q = (s: string) => document.body.querySelector<HTMLElement>(s);
const notes = () => [...document.body.querySelectorAll("[data-testid=key-change-note]")].map((e) => e.textContent);

const rotation = (step: string) => ({
  old_device_id: "old", new_device_id: "new", at: "2026-11-24T00:00:00Z", step, peers: [], discardable: false, reconnect: false, relay: "wss://r",
});
const state = (step: string | null) => ({ rotation: step ? rotation(step) : null, notices: [] });

beforeEach(() => {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) { this.setAttribute("open", ""); };
  proto.close = function (this: HTMLDialogElement) { this.removeAttribute("open"); this.dispatchEvent(new Event("close")); };
  localStorage.clear();
  kept.clear();
  for (const f of Object.values(api)) f.mockReset();
  for (const name of LISTENERS) api[name].mockImplementation(() => Promise.resolve(() => {}));
  for (const n of ["agents", "peers", "reverifications", "tasks"] as Name[]) api[n].mockResolvedValue([]);
  for (const n of ["takePairLink", "updateCheck", "takeOpenTarget", "pairingState", "pairingQr", "pairLinkRelay", "explainReason", "keyLimits", "autoPay"] as Name[]) api[n].mockResolvedValue(null);
  api.billingStatus.mockResolvedValue({ needed: false, state: "not_set", last4: null, problem: null, exposed_dir: null });
  api.approvals.mockResolvedValue({ available: false, running: false, problem: null, items: [] });
  api.appInfo.mockResolvedValue({ version: "0.1.0", backend: "relay", results_dir: "/tmp/batonly" });
  api.warnings.mockResolvedValue({ lines: [], clock_off: false });
  api.backgroundSettings.mockResolvedValue({ keep_running: false });
  api.onBackgroundNote.mockResolvedValue(() => {});
});
afterEach(() => {
  if (app) void unmount(app);
  app = null;
  document.body.innerHTML = "";
});

async function openApp() {
  app = mount(App, { target: document.body });
  flushSync();
  await settle();
}

describe("the key change line in Devices", () => {
  it("is read when Devices opens, and says so while the key change is unfinished", async () => {
    api.rotationStatus.mockResolvedValue(state("waiting"));
    await openApp();
    expect(api.rotationStatus).not.toHaveBeenCalled();
    await click("Devices");
    expect(api.rotationStatus).toHaveBeenCalledTimes(1);
    expect(notes()).toEqual(["You started changing this computer's key and didn't finish it. Open Settings to finish it."]);
  });

  it("keeps what it knew when a read fails", async () => {
    api.rotationStatus.mockResolvedValue(state("waiting"));
    await openApp();
    await click("Devices");
    expect(notes()).toHaveLength(1);
    api.rotationStatus.mockRejectedValue({ code: "busy", params: {} });
    // Close Devices, open it again: the read fails, the line stays.
    (q("#peers-title")?.closest("dialog") as HTMLDialogElement).close();
    await settle();
    await click("Devices");
    expect(api.rotationStatus).toHaveBeenCalledTimes(2);
    expect(notes()).toEqual(["You started changing this computer's key and didn't finish it. Open Settings to finish it."]);
  });

  it("is read again when the key change sheet closes", async () => {
    api.rotationStatus.mockResolvedValue(state(null));
    api.peers.mockResolvedValue([]);
    await openApp();
    await click("Settings");
    await click("Change this computer's key");
    const looks = api.rotationStatus.mock.calls.length;
    expect(looks).toBeGreaterThan(0);
    (q("#rotation-title")?.closest("dialog") as HTMLDialogElement).close();
    await settle();
    expect(api.rotationStatus.mock.calls.length).toBe(looks + 1);
  });
});
