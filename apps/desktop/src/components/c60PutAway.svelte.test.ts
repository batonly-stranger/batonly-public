// @vitest-environment happy-dom
//
// C60 PR 5 (#1461): what is kept for later is put away. AI billing (`BillingSheet`), the spending limit per task
// (`KeyLimitsSheet`) and automatic pay (`AutoPaySetting`) stay in the tree with their own tests (`billing.dom.test.ts`,
// `keyLimits.svelte.test.ts`, `freeTasks.svelte.test.ts`), but no screen opens them: the window shows no billing
// banner and never asks for the billing state, and Settings has no AI billing part. The Rust side (their commands
// are not registered) is held by `put_away_tests.rs`.
import { readdirSync, readFileSync, statSync } from "node:fs";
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
import SettingsDialog from "./SettingsDialog.svelte";

const LISTENERS: Name[] = [
  "onTaskUpdated", "onAgentsChanged", "onPeersChanged", "onReverifyChanged", "onUpdateAvailable", "onPairLink", "onOwnLink",
  "onOpenTarget", "onBackgroundNote", "onApprovalsUpdated", "onStatusChanged", "onPairingChanged",
  "onConnectorActivity", "onConnectorPeers", "onConnectorNotices",
];
// The wrappers of the put-away commands: nothing on a screen may call them.
const PUT_AWAY: Name[] = [
  "billingStatus", "billingSave", "billingTest", "billingRemove", "billingOpenKeysPage", "billingOpenSettingsPage",
  "keyLimits", "setKeyLimits", "previewKeyLimits", "autoPay", "setAutoPay", "sendAgainYouPay",
  "markOwnDevice", "unmarkOwnDevice",
];
// Words of the put-away screens and of the billing banners that opened them.
const WORDS = [/AI billing/i, /OpenRouter key/i, /Spending limit/i, /pay for the AI/i, /automatic/i];

let mounted: Record<string, unknown>[] = [];
async function settle() {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
}

beforeEach(() => {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) { this.setAttribute("open", ""); };
  proto.close = function (this: HTMLDialogElement) { this.removeAttribute("open"); };
  localStorage.clear();
  kept.clear();
  for (const f of Object.values(api)) f.mockReset();
  for (const name of LISTENERS) api[name].mockResolvedValue(() => {});
  for (const n of ["agents", "peers", "reverifications", "tasks"] as Name[]) api[n].mockResolvedValue([]);
  for (const n of ["takePairLink", "updateCheck", "takeOpenTarget", "pairingState", "pairingQr", "pairLinkRelay", "explainReason"] as Name[]) api[n].mockResolvedValue(null);
  // A saved key that can't be used: before C60 this was a "Fix" banner that opened the billing sheet.
  api.billingStatus.mockResolvedValue({ needed: true, state: "set", last4: "abcd", problem: { code: "key_rejected" }, exposed_dir: null });
  api.approvals.mockResolvedValue({ available: false, running: false, problem: null, items: [] });
  api.appInfo.mockResolvedValue({ version: "0.1.0", backend: "relay", results_dir: "/tmp/batonly" });
  api.warnings.mockResolvedValue({ lines: [], clock_off: false });
  api.backgroundSettings.mockResolvedValue({ keep_running: true, tray: "shown" });
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

function expectNoPutAwayCalls() {
  for (const name of PUT_AWAY) expect(api[name], name).not.toHaveBeenCalled();
}
function expectNoPutAwayWords() {
  const text = document.body.textContent ?? "";
  for (const w of WORDS) expect(text).not.toMatch(w);
}

describe("C60: the put-away screens can't be opened", () => {
  it("the window shows no billing banner and never reads the billing state", async () => {
    mounted.push(mount(App, { target: document.body }));
    flushSync();
    await settle();
    expect(document.body.querySelector('[data-testid="billing-banner"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="billing-late-banner"]')).toBeNull();
    expectNoPutAwayCalls();
    expectNoPutAwayWords();
    const settings = [...document.body.querySelectorAll("button")].find((b) => b.textContent?.trim() === "Settings");
    expect(settings?.title ?? "").not.toMatch(/billing/i);
  });

  it("Settings, opened from the window, has no AI billing, spending limit or automatic pay", async () => {
    mounted.push(mount(App, { target: document.body }));
    flushSync();
    await settle();
    const settings = [...document.body.querySelectorAll("button")].find((b) => b.textContent?.trim() === "Settings")!;
    settings.click();
    await settle();
    const dialog = document.body.querySelector("[data-settings-dialog]");
    expect(dialog?.hasAttribute("open")).toBe(true);
    expect(dialog?.querySelector('[data-testid="key-limits-row"]')).toBeNull();
    expect(dialog?.querySelector('[data-testid="auto-pay"]')).toBeNull();
    expect([...dialog!.querySelectorAll("h3")].map((h) => h.textContent)).not.toContain("AI billing");
    expectNoPutAwayCalls();
    expectNoPutAwayWords();
  });

  it("Settings alone mounts without any billing prop and reads nothing of what is put away", async () => {
    mounted.push(
      mount(SettingsDialog, { target: document.body, props: { onClose: vi.fn(), onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn() } }),
    );
    await settle();
    expectNoPutAwayCalls();
    expectNoPutAwayWords();
  });

  it("no screen that can be reached imports a put-away component", () => {
    // Put away (C60 PR 5), and the screens that only they or the unreachable "New task" box mount (removed by C60's
    // dead-code part): these may import one another, nothing else may.
    const putAway = ["BillingSheet", "KeyLimitsSheet", "AutoPaySetting", "ProviderBudget"];
    const allowed = new Set([...putAway, "PayInstead", "SendDialog", "TaskDetail"].map((n) => `${n}.svelte`));
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const f of readdirSync(dir)) {
        const p = join(dir, f);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.(svelte|ts)$/.test(f) && !/\.test\.ts$|test-/.test(f)) files.push(p);
      }
    };
    walk("src");
    const offenders = files.filter((p) => {
      if (allowed.has(p.split("/").pop()!)) return false;
      const src = readFileSync(p, "utf8");
      return putAway.some((c) => new RegExp(`from\\s+"[./]+(components/)?${c}\\.svelte"`).test(src));
    });
    expect(offenders).toEqual([]);
  });
});
