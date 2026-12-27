// @vitest-environment happy-dom
//
// What the updater tells the user outside a failed install (#855, #856): the quiet "no newer version seen" line and
// a refused check in Settings, and "release key changed" / "record damaged" in Settings and beside an offered update.
// Through the real App with the Rust side (lib/api) replaced.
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
const texts = (testid: string) => [...document.body.querySelectorAll(`[data-testid=${testid}]`)].map((e) => e.textContent);

const KEY_CHANGED = {
  code: "update_key_changed",
  params: { retired_key_id: "0B0B0B0B0B0B0B0B", trusted_key_id: "1C1C1C1C1C1C1C1C" },
};
const DAMAGED = { code: "update_record_damaged", params: {} };
const status = (over: Record<string, unknown> = {}) => ({
  up_to_date: false, newest_signed_at: null, notices: [], refused: null, ...over,
});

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

async function openSettings() {
  app = mount(App, { target: document.body });
  flushSync();
  await settle();
  await click("Settings");
}

describe("Settings, Updates", () => {
  it("shows the quiet line when the last check found nothing newer", async () => {
    const signed = Math.floor(Date.now() / 1000) - 5 * 86_400;
    api.updateStatus.mockResolvedValue(status({ up_to_date: true, newest_signed_at: signed }));
    await openSettings();
    const [line] = texts("update-up-to-date");
    expect(line).toMatch(
      /^No newer version of Batonly has been seen\. The newest release this computer has seen was signed on \d{4}-\d{2}-\d{2} \(5 days ago\)\.$/,
    );
    expect(texts("update-refused")).toEqual([]);
  });

  it("shows a refused check in words, with no key ID", async () => {
    api.updateStatus.mockResolvedValue(
      status({ refused: { code: "update_signed_before_seen", params: { signed_at: 1, newest_seen: 2 } } }),
    );
    await openSettings();
    expect(texts("update-refused")).toEqual([
      "The update offered is older than one this computer has already seen, so it was ignored. Try again later; if it keeps happening, please report it.",
    ]);
    expect(texts("update-up-to-date")).toEqual([]);
  });

  it("says which check a kept refusal is from, and shows the stale and never-verified warnings (#878)", async () => {
    api.updateStatus.mockResolvedValue(
      status({
        refused: { code: "update_version_mismatch", params: {} },
        refused_at: Date.UTC(2026, 10, 20) / 1000,
        notices: [
          { code: "update_stale", params: { signed_at: Date.UTC(2026, 7, 1) / 1000 } },
          { code: "update_never_verified", params: { built_at: Date.UTC(2026, 7, 2) / 1000 } },
        ],
      }),
    );
    await openSettings();
    expect(texts("update-refused")[0]).toMatch(/\(From the check on 2026-11-20, by this computer's date\.\)$/);
    const shown = texts("update-notice");
    expect(shown[0]).toMatch(/signed on 2026-08-01, more than 90 days ago/);
    expect(shown[1]).toMatch(/built on 2026-08-02/);
  });

  it("shows a changed release key and a damaged record, and no key ID", async () => {
    api.updateStatus.mockResolvedValue(
      status({ notices: [KEY_CHANGED, DAMAGED, { code: "from_the_future", params: {} }] }),
    );
    await openSettings();
    const shown = texts("update-notice");
    expect(shown).toHaveLength(2);
    expect(shown[0]).toMatch(/release key was changed/);
    expect(shown[1]).toMatch(/record of the updates it has seen was damaged/);
    expect(document.body.textContent).not.toMatch(/0B0B0B0B|1C1C1C1C/);
  });

  it("has no Updates section before a check, or without an updater", async () => {
    api.updateStatus.mockResolvedValue(status());
    await openSettings();
    expect([...document.body.querySelectorAll("h3")].map((h) => h.textContent)).not.toContain("Updates");
  });

  it("copes with a Rust side that fails", async () => {
    api.updateStatus.mockRejectedValue("no updater");
    await openSettings();
    expect(texts("update-up-to-date")).toEqual([]);
  });
});

describe("the update dialog", () => {
  it("shows the key change beside an offered update", async () => {
    api.updateCheck.mockResolvedValue({ version: "1.2.3", current: "1.2.0" });
    api.updateStatus.mockResolvedValue(status({ notices: [KEY_CHANGED] }));
    app = mount(App, { target: document.body });
    flushSync();
    await settle();
    expect(document.body.textContent).toMatch(/Batonly 1\.2\.3 is available/);
    expect(texts("update-notice")).toEqual([
      "Batonly's release key was changed. Updates are signed with the new key from now on, and this computer no longer accepts the old one. Nothing to do.",
    ]);
  });
});
