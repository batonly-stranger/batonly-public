// @vitest-environment happy-dom
//
// G23S4-S7: App.svelte's way into the Sharing screen from Settings, and out again.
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

// The entry's own gate is tested elsewhere; here it is set per test.
const gate = vi.hoisted(() => ({ open: true }));
vi.mock("../lib/shareFlow", async (original) => ({ ...(await original<typeof import("../lib/shareFlow")>()), canShareFromHere: () => gate.open }));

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
beforeEach(() => {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) { this.setAttribute("open", ""); };
  proto.close = function (this: HTMLDialogElement) { this.removeAttribute("open"); this.dispatchEvent(new Event("close")); };
  gate.open = true;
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
  api.warnings.mockResolvedValue({ lines: [], clock_off: false });
  api.backgroundSettings.mockResolvedValue({});
  api.keyLimits.mockResolvedValue(null);
  api.connectorPeers.mockResolvedValue({ peers: [{ peer: "dev-a", name: "Ada", typed_name: "Ada" }] });
  api.connectorGrants.mockResolvedValue({ grants: [] });
  api.onConnectorPeers.mockResolvedValue(() => {});
  api.onConnectorGrants.mockResolvedValue(() => {});
});
afterEach(() => {
  if (app) void unmount(app);
  app = null;
  document.body.innerHTML = "";
});


const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);

describe("the Sharing screen from the window", () => {
  it("opens from Settings, closes, and Settings is gone behind it", async () => {
    app = mount(App, { target: document.body });
    flushSync();
    await settle();
    const settings = [...document.body.querySelectorAll("button")].find((b) => b.textContent?.trim() === "Settings");
    settings?.click();
    await settle();
    expect(q("see-devices-open")).not.toBeNull();
    q("see-devices-open")?.click();
    await settle();
    expect(q("see-devices-open")).toBeNull();
    expect(q("devices-name")?.textContent).toContain("Ada");
    q("devices-close")?.click();
    await settle();
    expect(q("devices-name")).toBeNull();
  });
  it("has no way in from Settings while the gate is closed", async () => {
    gate.open = false;
    app = mount(App, { target: document.body });
    flushSync();
    await settle();
    const settings = [...document.body.querySelectorAll("button")].find((b) => b.textContent?.trim() === "Settings");
    settings?.click();
    await settle();
    expect(document.body.querySelector("dialog")).not.toBeNull();
    expect(q("see-devices-open")).toBeNull();
  });
});
