// @vitest-environment happy-dom
//
// C89 (#1777): the side list reads the people again when a notice is raised (the kind of device is kept after the
// pairing, and only a notices event says so), through the real App with the Rust side (lib/api) replaced.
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

beforeEach(() => {
  localStorage.clear();
  kept.clear();
  for (const f of Object.values(api)) f.mockReset();
  for (const name of LISTENERS) api[name].mockImplementation(() => Promise.resolve(() => {}));
  for (const n of ["agents", "peers", "reverifications", "tasks"] as Name[]) api[n].mockResolvedValue([]);
  for (const n of ["takePairLink", "updateCheck", "takeOpenTarget", "pairingState", "pairingQr", "pairLinkRelay", "explainReason", "keyLimits", "autoPay", "connectorActivity", "connectorPeers"] as Name[]) api[n].mockResolvedValue(null);
  api.billingStatus.mockResolvedValue({ needed: false, state: "not_set", last4: null, problem: null, exposed_dir: null });
  api.appInfo.mockResolvedValue({ version: "0.1.0", backend: "relay", results_dir: "/tmp/batonly" });
  api.warnings.mockResolvedValue({ lines: [], clock_off: false });
  api.backgroundSettings.mockResolvedValue({ keep_running: false });
});
afterEach(() => {
  if (app) void unmount(app);
  app = null;
  document.body.innerHTML = "";
});

async function open() {
  app = mount(App, { target: document.body });
  flushSync();
  await settle();
}

describe("one friend, one name in the side list (C89)", () => {
  it("reads the people again on a notices event, so the kind kept after the pairing shows", async () => {
    const handlers: (() => void)[] = [];
    api.onConnectorNotices.mockImplementation((h: () => void) => {
      handlers.push(h);
      return Promise.resolve(() => {});
    });
    api.approvals.mockResolvedValue({ available: true, running: true, problem: null, items: [] });
    api.connectorPeers.mockResolvedValue({ peers: [{ peer: "p1", own_device: false }] });
    await open();
    expect(document.body.textContent).toContain("A friend");
    expect(document.body.textContent).not.toContain("An iPhone");
    // The connector kept the kind of device after the pairing and raised only a notices event.
    api.connectorPeers.mockResolvedValue({ peers: [{ peer: "p1", own_device: false, kind: "iphone" }] });
    for (const h of handlers) h();
    await settle();
    expect(document.body.textContent).toContain("An iPhone");
  });
});
