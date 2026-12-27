// @vitest-environment happy-dom
//
// B's free tasks (12q): the setting "Use my key automatically when free tasks run out", through the real component.
// The Send dialog and task page tests went with those screens (C60, #1461).

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  api: {
    send: vi.fn(),
    resubmit: vi.fn(),
    pickFiles: vi.fn(),
    restoreFiles: vi.fn(),
    forgetRestore: vi.fn(),
    forgetPicks: vi.fn(),
    estimateCost: vi.fn(),
    billingStatus: vi.fn(),
    billingSave: vi.fn(),
    onStatusChanged: vi.fn(),
    explainReason: vi.fn(),
    keyLimits: vi.fn(),
    previewKeyLimits: vi.fn(),
    setKeyLimits: vi.fn(),
    billingOpenSettingsPage: vi.fn(),
    autoPay: vi.fn(),
    setAutoPay: vi.fn(),
    sendAgainYouPay: vi.fn(),
  },
}));

import { api } from "../lib/api";
import { autoPayChanges } from "../lib/autoPayChange.svelte";
import { kept as keptDrafts } from "../lib/kept";
import AutoPaySetting from "./AutoPaySetting.svelte";

const mocked = vi.mocked(api);

let mounted: Record<string, unknown>[] = [];
async function settle() {
  for (let i = 0; i < 5; i++) {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
  }
}
const q = <T extends Element = HTMLElement>(sel: string) => document.body.querySelector<T>(sel);
const text = (sel: string) => q(sel)?.textContent?.replace(/\s+/g, " ").trim() ?? null;

beforeEach(() => {
  localStorage.clear();
  keptDrafts.clear();
  vi.clearAllMocks();
  mocked.estimateCost.mockResolvedValue(null);
  mocked.billingStatus.mockResolvedValue({ needed: true, state: "set", last4: "wxyz", problem: null, exposed_dir: null });
  mocked.keyLimits.mockResolvedValue({ spend_usd: "5.00", lifetime_s: 172_800, stored_unreadable: false } as never);
  mocked.onStatusChanged.mockResolvedValue(() => {});
  mocked.explainReason.mockResolvedValue("The backend's words.");
  mocked.autoPay.mockResolvedValue(null);
  mocked.restoreFiles.mockResolvedValue({ token: null, available: [], missing: [], changed: [], declined: false });
  mocked.forgetRestore.mockResolvedValue(undefined);
  mocked.forgetPicks.mockResolvedValue(undefined);
  mocked.pickFiles.mockResolvedValue([]);
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});

describe("the setting \"Use my key automatically when free tasks run out\"", () => {
  const mountSetting = () => {
    mounted.push(mount(AutoPaySetting, { target: document.body }));
    flushSync();
  };
  const box = () => q<HTMLInputElement>('[data-testid="auto-pay"] input[type="checkbox"]')!;

  it("is off by default, and its words name both cases", async () => {
    mountSetting();
    await settle();
    expect(box().checked).toBe(false);
    expect(q('[data-testid="auto-pay-form"]')).toBeNull();
    const words = text('[data-testid="auto-pay"]')!;
    expect(words).toContain("Use my key automatically when free tasks run out");
    expect(words).toContain("refused because the free tasks are used up");
    expect(words).toContain("shows none left");
  });

  it("is turned on with A's own cap, and sends nothing for A until then", async () => {
    mocked.setAutoPay.mockResolvedValue(undefined);
    mountSetting();
    await settle();
    box().checked = true;
    box().dispatchEvent(new Event("change", { bubbles: true }));
    flushSync();
    expect(mocked.setAutoPay).not.toHaveBeenCalled();
    mocked.autoPay.mockResolvedValue({ spend: "0.50", daily: null, since_ms: 5 });
    q<HTMLFormElement>('[data-testid="auto-pay-form"]')!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await settle();
    expect(mocked.setAutoPay).toHaveBeenCalledWith("0.50", null);
    expect(text('[data-testid="auto-pay-on"]')).toBe("On: up to $0.50 for each task, and three times that in 24 hours.");
  });

  it("says so when A's own limit is below the cap, and not when it can't be read or is enough", async () => {
    mocked.autoPay.mockResolvedValue({ spend: "0.50", daily: null, since_ms: 5 });
    mocked.keyLimits.mockResolvedValue({ spend_usd: "0.20", lifetime_s: 172_800, stored_unreadable: false } as never);
    mountSetting();
    await settle();
    expect(text('[data-testid="auto-pay-on"]')).toBe("On: up to $0.50 for each task, and three times that in 24 hours.");
    expect(text('[data-testid="auto-pay-above-limit"]')).toContain("now $0.20 for each task, lower than this setting's $0.50");
    // The stored limit can't be read (the fields are defaults): nothing is claimed about it.
    for (const m of mounted.splice(0)) unmount(m);
    document.body.innerHTML = "";
    mocked.keyLimits.mockResolvedValue({ spend_usd: "0.20", lifetime_s: 172_800, stored_unreadable: true } as never);
    mountSetting();
    await settle();
    expect(q('[data-testid="auto-pay-above-limit"]')).toBeNull();
    for (const m of mounted.splice(0)) unmount(m);
    document.body.innerHTML = "";
    mocked.keyLimits.mockRejectedValue("no backend");
    mountSetting();
    await settle();
    expect(q('[data-testid="auto-pay-on"]')).not.toBeNull();
    expect(q('[data-testid="auto-pay-above-limit"]')).toBeNull();
  });

  it("shows the setting while the limit is still being read", async () => {
    mocked.autoPay.mockResolvedValue({ spend: "0.50", daily: null, since_ms: 5 });
    let answer: (v: never) => void = () => {};
    mocked.keyLimits.mockReturnValue(new Promise((r) => (answer = r as never)) as never);
    mountSetting();
    await settle();
    expect(text('[data-testid="auto-pay-on"]')).toContain("On:");
    expect(q('[data-testid="auto-pay-above-limit"]')).toBeNull();
    answer({ spend_usd: "0.20", lifetime_s: 172_800, stored_unreadable: false } as never);
    await settle();
    expect(q('[data-testid="auto-pay-above-limit"]')).not.toBeNull();
  });

  it("is turned off in one click", async () => {
    mocked.autoPay.mockResolvedValue({ spend: "0.50", daily: "2.00", since_ms: 5 });
    mocked.setAutoPay.mockResolvedValue(undefined);
    mountSetting();
    await settle();
    expect(box().checked).toBe(true);
    mocked.autoPay.mockResolvedValue(null);
    box().checked = false;
    box().dispatchEvent(new Event("change", { bubbles: true }));
    await settle();
    expect(mocked.setAutoPay).toHaveBeenCalledWith(null, null);
    expect(box().checked).toBe(false);
  });

  it("a setting it can't read is not shown as off, and can still be turned off", async () => {
    mocked.autoPay.mockRejectedValue("unreadable");
    mocked.setAutoPay.mockResolvedValue(undefined);
    mountSetting();
    await settle();
    expect(q('[data-testid="auto-pay-unreadable"]')).not.toBeNull();
    expect(q('[data-testid="auto-pay"] input[type="checkbox"]')).toBeNull();
    q<HTMLButtonElement>('[data-testid="auto-pay-turn-off"]')!.click();
    await settle();
    expect(mocked.setAutoPay).toHaveBeenCalledWith(null, null);
    expect(q('[data-testid="auto-pay-unreadable"]')).toBeNull();
    expect(box().checked).toBe(false);
  });

  it("says it is checking until the setting is read, not that it is off", async () => {
    let answer: (v: null) => void = () => {};
    mocked.autoPay.mockReturnValue(new Promise((r) => (answer = r)));
    mountSetting();
    flushSync();
    expect(q('[data-testid="auto-pay-checking"]')).not.toBeNull();
    expect(q('[data-testid="auto-pay"] input[type="checkbox"]')).toBeNull();
    answer(null);
    await settle();
    expect(q('[data-testid="auto-pay-checking"]')).toBeNull();
    expect(box().checked).toBe(false);
  });

  it("a turn-off that fails leaves the box on and says so", async () => {
    mocked.autoPay.mockResolvedValue({ spend: "0.50", daily: null, since_ms: 5 });
    mocked.setAutoPay.mockRejectedValue("no connection");
    mountSetting();
    await settle();
    box().checked = false;
    box().dispatchEvent(new Event("change", { bubbles: true }));
    await settle();
    expect(box().checked).toBe(true);
    expect(text('[role="alert"]')).toContain("Couldn't turn it off");
    expect(text('[data-testid="auto-pay-on"]')).toContain("On:");
  });

  it("tells the Send dialog and the task page when it is turned on or off, and not when nothing changed", async () => {
    mocked.setAutoPay.mockResolvedValue(undefined);
    mountSetting();
    await settle();
    const before = autoPayChanges.n;
    box().checked = true;
    box().dispatchEvent(new Event("change", { bubbles: true }));
    flushSync();
    // Opening the form changes nothing yet.
    expect(autoPayChanges.n).toBe(before);
    mocked.autoPay.mockResolvedValue({ spend: "0.50", daily: null, since_ms: 5 });
    q<HTMLFormElement>('[data-testid="auto-pay-form"]')!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await settle();
    expect(autoPayChanges.n).toBe(before + 1);
    mocked.autoPay.mockResolvedValue(null);
    box().checked = false;
    box().dispatchEvent(new Event("change", { bubbles: true }));
    await settle();
    expect(autoPayChanges.n).toBe(before + 2);
  });

  it("does not tell anyone when the setting could not be saved or turned off", async () => {
    mocked.autoPay.mockResolvedValue({ spend: "0.50", daily: null, since_ms: 5 });
    mocked.setAutoPay.mockRejectedValue("no connection");
    mountSetting();
    await settle();
    const before = autoPayChanges.n;
    box().checked = false;
    box().dispatchEvent(new Event("change", { bubbles: true }));
    await settle();
    expect(text('[role="alert"]')).toContain("Couldn't turn it off");
    expect(autoPayChanges.n).toBe(before);
  });

  it("refuses a cap of zero before asking the back end", async () => {
    mountSetting();
    await settle();
    box().checked = true;
    box().dispatchEvent(new Event("change", { bubbles: true }));
    flushSync();
    const i = q<HTMLInputElement>('[data-testid="auto-pay-form"] input')!;
    i.value = "0";
    i.dispatchEvent(new Event("input", { bubbles: true }));
    flushSync();
    q<HTMLFormElement>('[data-testid="auto-pay-form"]')!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    await settle();
    expect(mocked.setAutoPay).not.toHaveBeenCalled();
    expect(text('[role="alert"]')).toContain("above $0");
  });
});
