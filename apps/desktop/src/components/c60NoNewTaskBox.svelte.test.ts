// @vitest-environment happy-dom
//
// C60 (#1461), PR 2: the old "New task" box (SendDialog), the old task list (Inbox), the old task page (TaskDetail),
// its badge (StatusBadge) and "Pay instead" (PayInstead) are gone. Nothing in the app can open the old box: the real
// App, with the Rust side (lib/api) replaced, shows no such dialog after any press of its side list, and the friend's
// page (FriendsAgent, C53) is where sending starts. No source file names the removed screens.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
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

const REMOVED = ["SendDialog", "Inbox", "TaskDetail", "StatusBadge", "PayInstead"];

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

const AGENT = {
  key: "dev-a/research", peer_name: "Sam", agent_id: "research", name: "Research assistant", description: "",
  runtime: "openclaw", skills: [], modes: [1], default_mode: 1, max_caps: { wall_clock_s: 1800 },
  grant_expires_at_ms: null, accepts_files: true, max_file_bytes: 1024, cancel_stops_runtime: true, unverified: false,
  isolation: "shared", retention: null, kept_until: null, conversation_epoch: null,
};

beforeEach(() => {
  localStorage.clear();
  kept.clear();
  for (const f of Object.values(api)) f.mockReset();
  for (const name of LISTENERS) api[name].mockImplementation(() => Promise.resolve(() => {}));
  // A shared agent is there, so the old box would have had something to send to.
  api.agents.mockResolvedValue([AGENT]);
  for (const n of ["peers", "reverifications", "tasks"] as Name[]) api[n].mockResolvedValue([]);
  for (const n of ["takePairLink", "updateCheck", "takeOpenTarget", "pairingState", "pairingQr", "pairLinkRelay", "explainReason", "keyLimits", "autoPay", "connectorActivity", "connectorPeers"] as Name[]) api[n].mockResolvedValue(null);
  api.billingStatus.mockResolvedValue({ needed: false, state: "not_set", last4: null, problem: null, exposed_dir: null });
  api.appInfo.mockResolvedValue({ version: "0.1.0", backend: "relay", results_dir: "/tmp/batonly" });
  api.warnings.mockResolvedValue({ lines: [], clock_off: false });
  api.backgroundSettings.mockResolvedValue({ keep_running: false });
  api.approvals.mockResolvedValue({ available: true, running: true, problem: null, items: [] });
});
afterEach(() => {
  if (app) void unmount(app);
  app = null;
  document.body.innerHTML = "";
});

const oldBox = () =>
  document.body.querySelector('dialog[aria-labelledby="send-title"], #send-title') ??
  [...document.body.querySelectorAll("h2, button")].find((e) => /^\s*New task\s*$/.test(e.textContent ?? "")) ??
  null;

describe("the old \"New task\" box cannot be opened (C60)", () => {
  it("is not in the app, and no press in the side list opens it; the friend's page is the way in", async () => {
    app = mount(App, { target: document.body });
    flushSync();
    await settle();
    expect(oldBox()).toBeNull();
    const nav = document.body.querySelector("nav") ?? document.body;
    const labels = [...nav.querySelectorAll<HTMLButtonElement>("button")].map((b) => b.textContent?.trim() ?? "");
    expect(labels).toContain(USE_A_FRIENDS_AGENT);
    for (const label of labels) {
      const b = [...nav.querySelectorAll<HTMLButtonElement>("button")].find((x) => x.textContent?.trim() === label);
      b?.click();
      await settle();
      expect(oldBox(), label).toBeNull();
    }
    [...nav.querySelectorAll<HTMLButtonElement>("button")].find((x) => x.textContent?.trim() === USE_A_FRIENDS_AGENT)!.click();
    await settle();
    expect(document.body.querySelector('[data-testid="friends-agent"]')).not.toBeNull();
    expect(oldBox()).toBeNull();
  });
});

describe("no source file names a removed screen (C60)", () => {
  const files = (dir: string): string[] =>
    readdirSync(dir).flatMap((n) => {
      const p = join(dir, n);
      return statSync(p).isDirectory() ? files(p) : /\.(svelte|ts)$/.test(n) ? [p] : [];
    });

  it.each(REMOVED)("%s.svelte is gone and nothing imports it", (name) => {
    expect(existsSync(`src/components/${name}.svelte`)).toBe(false);
    const importers = files("src").filter((p) => readFileSync(p, "utf8").includes(`/${name}.svelte"`));
    expect(importers).toEqual([]);
  });

  it("App keeps no state for the old box", () => {
    const app = readFileSync("src/App.svelte", "utf8");
    expect(app).not.toMatch(/\bsending\b/);
    expect(app).not.toMatch(/\bresendOf\b/);
  });
});
