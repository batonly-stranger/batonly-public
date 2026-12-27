// @vitest-environment happy-dom
//
// C46 (#1447, Dee): the line at the top of "In your hand" while the approvals list cannot be read, through the real
// App with the Rust side (lib/api) replaced: shown from `approvals.problem`, left out only when `owner_hand` reads the
// switch off and the count zero, gone once the list reads again, and "Check again" reads it again.
import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import type { api as realApi } from "../lib/api";
import { CANT_SHOW_WAITING, CHECK_AGAIN } from "../lib/handUnreadable";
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
const line = () => document.body.querySelector('[data-testid="hand-unreadable"]');
const UNREADABLE = { available: true, running: true, problem: "Approvals can't be read: x", items: [] };
const READS = { available: true, running: true, problem: null, items: [] };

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

describe("the unreadable-list line in the App (C46, Dee)", () => {
  it("shows while the list cannot be read and a card may wait", async () => {
    api.approvals.mockResolvedValue(UNREADABLE);
    api.ownerHand.mockResolvedValue({ askEachTask: true, cardsWaiting: 0 });
    await open();
    expect(api.ownerHand).toHaveBeenCalled();
    expect(line()?.textContent).toContain(CANT_SHOW_WAITING);
  });

  it("is left out when the switch reads off and the count reads zero", async () => {
    api.approvals.mockResolvedValue(UNREADABLE);
    api.ownerHand.mockResolvedValue({ askEachTask: false, cardsWaiting: 0 });
    await open();
    expect(line()).toBeNull();
  });

  it("shows when the facts cannot be read, the read fails, or the count is unknown", async () => {
    for (const hand of [
      Promise.resolve({ askEachTask: null, cardsWaiting: null }),
      Promise.resolve({ askEachTask: false, cardsWaiting: null }),
      Promise.reject(new Error("no")),
    ]) {
      api.approvals.mockResolvedValue(UNREADABLE);
      api.ownerHand.mockReturnValue(hand);
      await open();
      expect(line()?.textContent).toContain(CANT_SHOW_WAITING);
      void unmount(app!);
      app = null;
      document.body.innerHTML = "";
    }
  });

  it("reads the facts again at each approvals change, so an old reading never keeps it hidden", async () => {
    let push: (st: unknown) => void = () => {};
    api.onApprovalsUpdated.mockImplementation((h: (st: unknown) => void) => {
      push = h;
      return Promise.resolve(() => {});
    });
    api.approvals.mockResolvedValue(UNREADABLE);
    api.ownerHand.mockResolvedValue({ askEachTask: false, cardsWaiting: 0 });
    await open();
    expect(line()).toBeNull();
    // The owner turned "Ask me before each task" on; the list still cannot be read.
    api.ownerHand.mockResolvedValue({ askEachTask: true, cardsWaiting: 0 });
    push({ ...UNREADABLE });
    await settle();
    expect(line()?.textContent).toContain(CANT_SHOW_WAITING);
  });

  it("forgets the reading once the list reads, so the next problem starts from unknown", async () => {
    let push: (st: unknown) => void = () => {};
    api.onApprovalsUpdated.mockImplementation((h: (st: unknown) => void) => {
      push = h;
      return Promise.resolve(() => {});
    });
    api.approvals.mockResolvedValue(UNREADABLE);
    api.ownerHand.mockResolvedValue({ askEachTask: false, cardsWaiting: 0 });
    await open();
    expect(line()).toBeNull();
    push(READS);
    await settle();
    // The next problem: shown at once, before the facts are read again.
    api.ownerHand.mockReturnValue(new Promise(() => {}));
    push({ ...UNREADABLE });
    flushSync();
    expect(line()?.textContent).toContain(CANT_SHOW_WAITING);
  });

  it("is not there, and asks nothing, while the list reads", async () => {
    api.approvals.mockResolvedValue(READS);
    await open();
    expect(line()).toBeNull();
    expect(api.ownerHand).not.toHaveBeenCalled();
  });

  it("Check again reads the list again; the line goes once it reads, and stays when it does not", async () => {
    api.approvals.mockResolvedValue(UNREADABLE);
    api.ownerHand.mockResolvedValue({ askEachTask: true, cardsWaiting: 1 });
    await open();
    const press = async () => {
      const b = [...document.body.querySelectorAll("button")].find((x) => x.textContent?.trim() === CHECK_AGAIN);
      (b as HTMLButtonElement).click();
      await settle();
    };
    const asked = api.approvals.mock.calls.length;
    await press();
    expect(api.approvals.mock.calls.length).toBe(asked + 1);
    expect(line()?.textContent).toContain(CANT_SHOW_WAITING);
    api.approvals.mockRejectedValueOnce(new Error("still not"));
    await press();
    expect(line()?.querySelectorAll("p").length).toBe(1);
    api.approvals.mockResolvedValue(READS);
    await press();
    expect(line()).toBeNull();
  });
});
