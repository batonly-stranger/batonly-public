// @vitest-environment happy-dom
//
// #1450 (C49 part 4b, Dee): a click on the notice for several waiting cards opens the main window on "In your hand"
// ("My agent"), not the old approvals dialog. Through the real App with the Rust side (lib/api) replaced.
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
import { USE_A_FRIENDS_AGENT } from "./SideList.svelte";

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
const READS = { available: true, running: true, problem: null, items: [] };

beforeEach(() => {
  localStorage.clear();
  kept.clear();
  for (const f of Object.values(api)) f.mockReset();
  for (const name of LISTENERS) api[name].mockImplementation(() => Promise.resolve(() => {}));
  for (const n of ["agents", "peers", "reverifications", "tasks", "inviteJoins", "friendAgentRemovals"] as Name[]) {
    api[n].mockResolvedValue([]);
  }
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

describe("the several-cards notice in the App", () => {
  it("opens My agent, with In your hand, from another page", async () => {
    api.approvals.mockResolvedValue(READS);
    api.ownerHand.mockResolvedValue({ askEachTask: true, cardsWaiting: 0 });
    let opened: (() => void) | null = null;
    api.onOpenTarget.mockImplementation((h: () => void) => {
      opened = h;
      return Promise.resolve(() => {});
    });
    await open();
    const side = [...document.body.querySelectorAll<HTMLButtonElement>("nav button, aside button, button")];
    const friends = side.find((b) => b.textContent?.trim() === USE_A_FRIENDS_AGENT)!;
    friends.click();
    await settle();
    expect(friends.getAttribute("aria-current")).toBe("page");
    expect(document.body.querySelector('[data-testid="no-cards"]')).toBeNull();

    api.takeOpenTarget.mockResolvedValue({ kind: "hand" });
    opened!();
    await settle();
    expect(friends.getAttribute("aria-current")).toBeNull();
    expect(document.body.querySelector('[data-testid="no-cards"]')).not.toBeNull();
    expect(document.body.querySelector("dialog[open]")).toBeNull();
  });
});
