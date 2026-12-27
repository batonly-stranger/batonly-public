// @vitest-environment happy-dom
//
// The AI billing sheet in a DOM: the key A types is never put back on the
// page. (The setup flow from the old Send dialog went with it: C60, #1461.)

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { flushSync, mount, unmount } from "svelte";
import { onLateBillingFailure } from "../lib/billing";
import type { BillingStatus, KeyCheck } from "../lib/types";

// Not a real key.
const KEY = "sk-or-v1-test-0123456789abwxyz";

const notSet: BillingStatus = { needed: true, state: "not_set", last4: null, problem: null, exposed_dir: null };
const set: BillingStatus = { needed: true, state: "set", last4: "wxyz", problem: null, exposed_dir: null };
const works: KeyCheck = {
  limit_usd: "20",
  limit_remaining_usd: "7.25",
  expires_at: null,
  kind_unknown: false,
  workspace_budget: { state: "none" },
  balance_usd: "20.5",
  auto_topup: "unknown",
};

const api = vi.hoisted(() => ({
  billingStatus: vi.fn(),
  billingSave: vi.fn(),
  billingTest: vi.fn(),
  billingRemove: vi.fn(),
  billingOpenKeysPage: vi.fn(),
  billingOpenSettingsPage: vi.fn(),
  onStatusChanged: vi.fn(),
  estimateCost: vi.fn(),
  send: vi.fn(),
  pickFiles: vi.fn(),
  forgetPicks: vi.fn(),
}));
vi.mock("../lib/api", () => ({ api }));

import BillingSheet from "./BillingSheet.svelte";

// The test DOM may not implement modal dialogs.
function polyfillDialog() {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
}

/** Let promises settle and Svelte update the page. */
async function settle() {
  for (let i = 0; i < 5; i++) {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
  }
}

function type(el: HTMLInputElement | HTMLTextAreaElement, text: string) {
  el.value = text;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  flushSync();
}

function button(root: ParentNode, label: string): HTMLButtonElement {
  const found = [...root.querySelectorAll("button")].find((b) => b.textContent?.trim() === label);
  if (!found) throw new Error(`no "${label}" button in: ${root.textContent}`);
  return found;
}

function click(el: HTMLElement) {
  el.click();
  flushSync();
}

/** Every place the page could hold text: markup, and the live values of its fields. */
function everything(): string {
  const values = [...document.querySelectorAll("input, textarea")].map(
    (f) => (f as HTMLInputElement).value,
  );
  return document.documentElement.outerHTML + values.join("\n");
}

const sheet = () => document.querySelector<HTMLDialogElement>('dialog[aria-labelledby="billing-title"]');

let app: ReturnType<typeof mount> | null = null;

beforeEach(() => {
  polyfillDialog();
  for (const f of Object.values(api)) f.mockReset();
  api.estimateCost.mockResolvedValue(null);
  api.billingOpenKeysPage.mockResolvedValue(undefined);
  api.billingOpenSettingsPage.mockResolvedValue(undefined);
  api.onStatusChanged.mockResolvedValue(() => {});
  api.forgetPicks.mockResolvedValue(undefined);
});

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = "";
});

describe("the AI billing sheet", () => {
  const status = () => sheet()!.querySelector('[data-testid="billing-status"]')!.textContent!;
  const notSaved = () => sheet()!.querySelector<HTMLElement>('[data-testid="billing-not-saved"]');

  async function open(initial: BillingStatus) {
    api.billingStatus.mockResolvedValue(initial);
    app = mount(BillingSheet, { target: document.body, props: { onClose: () => {} } });
    await settle();
    return sheet()!;
  }

  it("never puts the key back on the page after saving", async () => {
    api.billingSave.mockResolvedValue({ status: set, check: works });
    const root = await open(notSet);
    expect(status()).toContain("Not set up");

    const field = root.querySelector<HTMLInputElement>("input")!;
    // Hidden as typed, and not offered to the browser's autofill.
    expect(field.type).toBe("password");
    expect(field.autocomplete).toBe("off");
    type(field, KEY);
    click(button(root, "Save"));
    await settle();

    // One call: the Rust side checks the key, then stores it.
    expect(api.billingSave).toHaveBeenCalledExactlyOnceWith(KEY, {});
    expect(api.billingTest).not.toHaveBeenCalled();
    expect(field.value).toBe("");
    const page = everything();
    expect(page).not.toContain(KEY);
    expect(page).not.toContain("0123456789");
    expect(status()).toContain("Set (…wxyz)");
    expect(status()).toContain("$7.25 left of its $20.00 limit");
  });

  it("doesn't save a key that fails the check, and says the old one is unchanged", async () => {
    api.billingSave.mockRejectedValue({ code: "not_management_key", params: { inconclusive: false } });
    const root = await open(set);
    const field = root.querySelector<HTMLInputElement>("input")!;
    type(field, KEY);
    click(button(root, "Save"));
    await settle();

    const note = notSaved()!;
    expect(note.textContent).toContain("Not saved.");
    expect(note.textContent).toContain("ordinary OpenRouter API key");
    expect(note.textContent).toContain("The key you saved before is unchanged.");
    // An answer from OpenRouter can't be overridden.
    expect(note.querySelector("button")).toBeNull();
    // The saved key's status is as it was.
    expect(status()).toContain("Set (…wxyz)");
    // What was typed is still in the password field, and nowhere in the markup.
    expect(field.value).toBe(KEY);
    expect(document.documentElement.outerHTML).not.toContain(KEY);
  });

  it("offers to save unchecked only when OpenRouter couldn't be asked", async () => {
    api.billingSave.mockRejectedValueOnce({ code: "network", params: { inconclusive: true } });
    const root = await open(notSet);
    type(root.querySelector<HTMLInputElement>("input")!, KEY);
    click(button(root, "Save"));
    await settle();
    expect(notSaved()!.textContent).toContain("Couldn't reach OpenRouter");
    expect(notSaved()!.textContent).not.toContain("saved before");

    api.billingSave.mockResolvedValueOnce({ status: set, check: null });
    click(button(notSaved()!, "Save without checking"));
    await settle();
    expect(api.billingSave).toHaveBeenLastCalledWith(KEY, { unchecked: true });
    expect(notSaved()).toBeNull();
    expect(status()).toContain("Set (…wxyz)");
    expect(status()).toContain("Saved without checking");
    expect(everything()).not.toContain(KEY);
  });

  it("refuses a key that can't see the running tasks' keys, with no way to save it anyway", async () => {
    api.billingSave.mockRejectedValue({ code: "other_account", params: { running: 2, unseen: 2, unchecked: 0 } });
    const root = await open(set);
    type(root.querySelector<HTMLInputElement>("input")!, KEY);
    click(button(root, "Save"));
    await settle();
    const note = notSaved()!;
    const words = note.textContent!.replace(/\s+/g, " ");
    expect(words).toContain(
      "This key can't see the keys your running tasks use. Wait for those tasks to finish, or cancel them, then save it.",
    );
    expect(words).toContain("The key you saved before is unchanged.");
    // No "save anyway", no "save without checking": nothing gets past it.
    expect(note.querySelector("button")).toBeNull();
    expect(words).not.toMatch(/anyway|leave/i);
    expect(api.billingSave).toHaveBeenCalledExactlyOnceWith(KEY, {});
    // Still in the password field to save later, and nowhere in the markup.
    expect(document.documentElement.outerHTML).not.toContain(KEY);
  });

  it("refuses a key it couldn't check against the running tasks' keys, and says to try again", async () => {
    // "Save without checking" got it past a /key that couldn't be asked; the running keys still couldn't be checked.
    api.billingSave.mockRejectedValueOnce({ code: "network", params: { inconclusive: true } });
    const root = await open(set);
    type(root.querySelector<HTMLInputElement>("input")!, KEY);
    click(button(root, "Save"));
    await settle();
    api.billingSave.mockRejectedValueOnce({ code: "running_unchecked", params: { running: 3, unseen: 0, unchecked: 3 } });
    click(button(notSaved()!, "Save without checking"));
    await settle();
    expect(api.billingSave).toHaveBeenLastCalledWith(KEY, { unchecked: true });
    const note = notSaved()!;
    expect(note.textContent).toContain("couldn't check whether this key can see the keys your running tasks use");
    expect(note.textContent).toContain("Try again in a moment");
    expect(note.querySelector("button")).toBeNull();
  });

  it("says how many running keys a key can't see when it sees only some", async () => {
    api.billingSave.mockRejectedValue({ code: "other_account", params: { running: 3, unseen: 1, unchecked: 0 } });
    const root = await open(set);
    type(root.querySelector<HTMLInputElement>("input")!, KEY);
    click(button(root, "Save"));
    await settle();
    expect(notSaved()!.textContent).toContain("This key can't see 1 of the 3 keys your running tasks use.");
    expect(notSaved()!.querySelector("button")).toBeNull();
  });

  it("can be closed again when an operation takes very long, and a late failure goes to the app", async () => {
    let fail: (e: unknown) => void = () => {};
    api.billingSave.mockReturnValue(new Promise((_, reject) => (fail = reject)));
    api.billingStatus.mockResolvedValue(notSet);
    const late: unknown[] = [];
    const stop = onLateBillingFailure((e) => late.push(e));
    app = mount(BillingSheet, { target: document.body, props: { onClose: () => {}, slowAfterMs: 30 } });
    await settle();
    const root = sheet()!;
    type(root.querySelector<HTMLInputElement>("input")!, KEY);
    click(button(root, "Save"));
    await settle();
    await new Promise((r) => setTimeout(r, 60));
    await settle();
    const slow = root.querySelector('[data-testid="billing-slow"]')!.textContent!.replace(/\s+/g, " ");
    expect(slow).toContain("still working in the background");
    expect(slow).toContain("if it doesn't work, Batonly tells you at the top of the window");
    expect(button(root, "Close").disabled).toBe(false);
    const escape = new Event("cancel", { cancelable: true });
    root.dispatchEvent(escape);
    expect(escape.defaultPrevented).toBe(false);
    // Nothing else can be started meanwhile from here.
    expect(button(root, "Checking…").disabled).toBe(true);

    // Closed; then the save fails. Nobody is looking at the sheet: the app is told.
    unmount(app);
    app = null;
    expect(late).toEqual([]);
    fail({ code: "other_account", params: { running: 1, unseen: 1, unchecked: 0 } });
    await settle();
    expect(late).toEqual([{ code: "other_account", params: { running: 1, unseen: 1, unchecked: 0 } }]);
    stop();
  });

  it("keeps a failure it can show to itself", async () => {
    const late: unknown[] = [];
    const stop = onLateBillingFailure((e) => late.push(e));
    api.billingSave.mockRejectedValue({ code: "invalid", params: { inconclusive: false } });
    const root = await open(notSet);
    type(root.querySelector<HTMLInputElement>("input")!, KEY);
    click(button(root, "Save"));
    await settle();
    expect(notSaved()!.textContent).toContain("doesn't recognise this key");
    expect(late).toEqual([]);
    stop();
  });

  it("shows what is saved now when an earlier operation ends while it is open", async () => {
    let changed: () => void = () => {};
    api.onStatusChanged.mockImplementation((handler: () => void) => {
      changed = handler;
      return Promise.resolve(() => {});
    });
    await open(notSet);
    expect(status()).toContain("Not set up");
    api.billingStatus.mockResolvedValue(set);
    changed();
    await settle();
    expect(status()).toContain("Set (…wxyz)");
  });

  it("doesn't offer to skip an answer from OpenRouter about the running keys", async () => {
    api.billingSave.mockRejectedValue({ code: "forbidden", params: { inconclusive: false } });
    const root = await open(set);
    type(root.querySelector<HTMLInputElement>("input")!, KEY);
    click(button(root, "Save"));
    await settle();
    expect(notSaved()!.textContent).toContain("OpenRouter refuses this key");
    expect(notSaved()!.querySelector("button")).toBeNull();
  });

  it("shows a key file it can't open as unreadable, not as not set up", async () => {
    await open({
      ...notSet,
      state: "unusable",
      problem: { code: "unreadable", params: { path: "/d/openrouter-mgmt", kind: "PermissionDenied" } },
    });
    expect(status()).toContain("Can't read the key file");
    expect(status()).toContain("couldn't read the saved key (/d/openrouter-mgmt)");
    expect(status()).not.toContain("Not set up");
  });

  it("says why the saved key doesn't work when tested, from the code alone", async () => {
    api.billingTest.mockRejectedValue({ code: "forbidden", params: { inconclusive: false } });
    const root = await open(set);
    click(button(root, "Test key"));
    await settle();
    expect(api.billingTest).toHaveBeenCalledExactlyOnceWith(null);
    expect(status()).toContain("Not working");
    expect(status()).toContain("OpenRouter refuses this key");
  });

  it("locks the field while a save is under way, so nothing typed meanwhile is lost", async () => {
    let finish: (v: unknown) => void = () => {};
    api.billingSave.mockReturnValue(new Promise((r) => (finish = r)));
    const root = await open(notSet);
    const field = root.querySelector<HTMLInputElement>("input")!;
    type(field, KEY);
    click(button(root, "Save"));
    await settle();
    expect(field.disabled).toBe(true);
    expect(button(root, "Checking…").disabled).toBe(true);
    // The sheet stays open until the answer is in: Close is off, and Escape is cancelled.
    expect(button(root, "Close").disabled).toBe(true);
    const escape = new Event("cancel", { cancelable: true });
    root.dispatchEvent(escape);
    expect(escape.defaultPrevented).toBe(true);
    finish({ status: set, check: works });
    await settle();
    expect(field.disabled).toBe(false);
    expect(field.value).toBe("");
    expect(button(root, "Done").disabled).toBe(false);
    const later = new Event("cancel", { cancelable: true });
    root.dispatchEvent(later);
    expect(later.defaultPrevented).toBe(false);
  });

  it("tests a pasted key without saving it", async () => {
    api.billingTest.mockResolvedValue(works);
    const root = await open(notSet);
    // Nothing to test yet.
    expect(button(root, "Test key").disabled).toBe(true);
    type(root.querySelector<HTMLInputElement>("input")!, KEY);
    click(button(root, "Test key"));
    await settle();
    expect(api.billingTest).toHaveBeenCalledExactlyOnceWith(KEY);
    expect(api.billingSave).not.toHaveBeenCalled();
    expect(root.textContent).toContain("This key works.");
    expect(root.textContent).toContain("Press Save to use it.");
    expect(status()).toContain("Not set up");
    expect(document.documentElement.outerHTML).not.toContain(KEY);
    // What firmly limits the account comes with the check. No budget is the usual case: a note, not a warning,
    // and it asks for auto top-up to stay off.
    const firm = root.querySelector('[data-testid="billing-firm-limit"]');
    expect(firm?.textContent).toContain(
      "Batonly asks your AI provider to stop each task at about your limit. It isn't a hard stop.",
    );
    expect(firm?.textContent).toContain("your balance, as long as auto top-up is off. You can also set a budget in your OpenRouter workspace.");
    expect(firm?.textContent).toContain("Balance now: $20.50.");
    expect(firm?.classList.contains("warn")).toBe(false);
    expect(firm?.getAttribute("role")).toBe("note");
    // The check's own line says it now: the general one before the check is gone, so it isn't said twice.
    expect(root.querySelector('[data-testid="provider-budget"]')).toBeNull();
    // With a link to where auto top-up is turned off.
    click(button(root, "Open your OpenRouter settings"));
    expect(api.billingOpenSettingsPage).toHaveBeenCalledExactlyOnceWith();
  });

  it("says nothing of a firm limit until a key was checked, or when the check failed", async () => {
    const root = await open(set);
    expect(root.querySelector('[data-testid="billing-firm-limit"]')).toBeNull();
    api.billingTest.mockRejectedValue({ code: "network", params: { inconclusive: true } });
    click(button(root, "Test key"));
    await settle();
    expect(root.querySelector('[data-testid="billing-firm-limit"]')).toBeNull();
  });

  it("removes the key after saying what happens to running tasks and to the key itself", async () => {
    api.billingRemove.mockResolvedValue(notSet);
    const root = await open(set);
    click(button(root, "Remove…"));
    expect(api.billingRemove).not.toHaveBeenCalled();
    expect(root.textContent!.replace(/\s+/g, " ")).toContain(
      "While tasks you're paying for are still running the key can't be removed",
    );
    // Removing isn't revoking: the key still works at OpenRouter.
    expect(root.textContent).toContain("This only removes the key from this computer.");
    click(button(root, "Manage your keys on openrouter.ai"));
    expect(api.billingOpenKeysPage).toHaveBeenCalledExactlyOnceWith();
    click(button(root, "Remove the key"));
    await settle();
    expect(api.billingRemove).toHaveBeenCalledOnce();
    expect(status()).toContain("Not set up");
  });

  it("says next to the key, before a check, that a task's limit isn't a hard stop, and links to the OpenRouter settings", async () => {
    api.billingSave.mockResolvedValue({ status: set, check: works });
    const root = await open(notSet);
    const words = root.textContent!.replace(/\s+/g, " ");
    expect(words).toContain("Batonly makes a separate key with that task's spend cap as its limit");
    expect(words).not.toMatch(/can spend no more than|never more than/);
    expect(root.querySelector('[data-testid="provider-budget"]')!.textContent!.replace(/\s+/g, " ").trim()).toBe(
      "Batonly asks your AI provider to stop each task at about your limit. It isn't a hard stop. The firm limit is what OpenRouter will actually charge: your balance, as long as auto top-up is off. Open your OpenRouter settings (in your browser).",
    );
    click(button(root, "Open your OpenRouter settings"));
    expect(api.billingOpenSettingsPage).toHaveBeenCalledExactlyOnceWith();
    expect(api.billingOpenKeysPage).not.toHaveBeenCalled();
    // It only points the way: the key is saved as ever, whether or not A went there.
    expect(api.billingSave).not.toHaveBeenCalled();
    type(root.querySelector<HTMLInputElement>("input")!, KEY);
    click(button(root, "Save"));
    await settle();
    expect(api.billingSave).toHaveBeenCalledExactlyOnceWith(KEY, {});
  });

  it("doesn't remove the key while tasks you pay for are running, and says why", async () => {
    api.billingRemove.mockRejectedValue({ code: "tasks_running", params: { running: 2 } });
    const root = await open(set);
    click(button(root, "Remove…"));
    click(button(root, "Remove the key"));
    await settle();
    expect(api.billingRemove).toHaveBeenCalledOnce();
    expect(root.querySelector('[role="alert"]')!.textContent).toContain(
      "Tasks you're paying for are still running. Their keys need this management key to be closed. Remove it once they finish, or cancel them.",
    );
    // Still set, and still there to try again later.
    expect(status()).toContain("Set (…wxyz)");
    expect(button(root, "Remove the key").disabled).toBe(false);
  });

  it("warns when Windows keeps the key where other users may read it", async () => {
    const root = await open({ ...set, exposed_dir: "C:\\batonly" });
    const warning = root.querySelector('[data-testid="billing-exposed"]')!;
    expect(warning.textContent).toContain("C:\\batonly");
    expect(warning.textContent).toContain("outside your Windows user folder");
    unmount(app!);
    app = null;
    document.body.innerHTML = "";
    expect((await open(set)).querySelector('[data-testid="billing-exposed"]')).toBeNull();
  });

  it("opens OpenRouter through the Rust side, which holds the address", async () => {
    const root = await open(notSet);
    click(button(root, "Create one on openrouter.ai"));
    expect(api.billingOpenKeysPage).toHaveBeenCalledExactlyOnceWith();
  });
});
