// @vitest-environment happy-dom
//
// A's own spending limit per task (M2-01), through the real components with
// the Rust side (lib/api) replaced: the setting and the grant notices. The
// "Use $X" way out went with the old Send dialog (C60, #1461).

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { withActions } from "../lib/test-actions";
import type {
  AgentSummary,
  AppInfo,
  GrantChange,
  GrantNotice,
  IpcError,
  KeyLimits,
  KeyLimitsSet,
  SendTaskRequest,
  TaskView,
} from "../lib/types";

vi.mock("../lib/api", () => ({
  api: {
    keyLimits: vi.fn(),
    autoPay: vi.fn(async () => null),
    setKeyLimits: vi.fn(),
    previewKeyLimits: vi.fn(),
    tasks: vi.fn(),
    send: vi.fn(),
    pickFiles: vi.fn(),
    forgetPicks: vi.fn(),
    restoreFiles: vi.fn(),
    forgetRestore: vi.fn(),
    estimateCost: vi.fn(),
    billingStatus: vi.fn(),
    onStatusChanged: vi.fn(),
    backgroundSettings: vi.fn(),
    onBackgroundNote: vi.fn(),
    setKeepRunning: vi.fn(),
    billingOpenKeysPage: vi.fn(),
    billingOpenSettingsPage: vi.fn(),
  },
}));

import { api } from "../lib/api";
import { kept } from "../lib/kept";
import GrantNoticeList from "./GrantNoticeList.svelte";
import KeyLimitsSheet from "./KeyLimitsSheet.svelte";
import SettingsDialog from "./SettingsDialog.svelte";

const mocked = vi.mocked(api);

/** What `key_limits` answers before A has set anything. */
const limits: KeyLimits = {
  stored_unreadable: false,
  spend_usd: "10.00",
  lifetime_s: 172_800,
  min_spend_usd: "0.000001",
  max_spend_usd: "1000.00",
  min_lifetime_s: 93_600,
  max_lifetime_s: 2_678_400,
  default_spend_usd: "10.00",
  default_lifetime_s: 172_800,
};
const unreadable: KeyLimits = { ...limits, stored_unreadable: true };
const set = (more: Partial<KeyLimitsSet> = {}): KeyLimitsSet => ({ ...limits, tasks_stopping: 0, ...more });
const coded = (code: string, params: Record<string, unknown> = {}): IpcError => ({ code, params });

const research: AgentSummary = {
  key: "dev-a/research",
  peer_name: "Sam",
  agent_id: "research",
  name: "Research assistant",
  description: "",
  runtime: "openclaw",
  skills: [{ id: "summarise", name: "Summarise", description: "", needs_approval: false }],
  modes: [1, 2, 3],
  default_mode: 2,
  max_caps: { spend_usd: "50.00", wall_clock_s: 14_400, turns: 400 },
  grant_expires_at_ms: null,
  accepts_files: false,
  max_file_bytes: 0,
  cancel_stops_runtime: true,
  unverified: false,
  isolation: "shared",
  retention: null,
  kept_until: null,
  conversation_epoch: null,
};
const other: AgentSummary = { ...research, key: "dev-b/ops", agent_id: "ops", name: "Ops helper", peer_name: "Maya" };

function task(more: Partial<TaskView> = {}): TaskView {
  return withActions({
    local_id: "local-1",
    task_id: "task-1",
    context_id: "ctx-1",
    context_restarted: false,
    agent_key: research.key,
    agent_name: research.name,
    peer_name: "Sam",
    skill_id: "summarise",
    mode: 2,
    caps: { spend_usd: "8.00", wall_clock_s: 1800 },
    b_caps: null,
    title: "Summarise",
    prompt: "Summarise the report.",
    attachments: [],
    delivery: "acked",
    state: "TASK_STATE_WORKING",
    reason: null,
    waiting_on: null,
    status_message: null,
    resubmittable: null,
    artifacts: [],
    usage: null,
    timeline: [],
    results_dir: null,
    created_at: "2026-11-19T10:00:00Z",
    updated_at: "2026-11-19T10:01:00Z",
    version: 3,
    status: "working",
    status_label: "Working",
    ...more,
  });
}

const notice = (device_id: string, peer_name: string | null, changes: GrantChange[]): GrantNotice => ({
  device_id,
  peer_name,
  changes,
  since_ms: 1000,
});
const youMayPay = notice("dev-a", "Sam", [{ agent_id: "research", change: "mode2_added" }]);

// The test DOM lays nothing out, so what is in view is the test's to say.
class InView {
  static all: InView[] = [];
  watched = new Set<Element>();
  constructor(private report: IntersectionObserverCallback) {
    InView.all.push(this);
  }
  observe(el: Element) {
    this.watched.add(el);
  }
  unobserve(el: Element) {
    this.watched.delete(el);
  }
  disconnect() {
    this.watched.clear();
  }
  takeRecords() {
    return [];
  }
  /** Bring into view what is watched (all of it, or what `which` picks), `ratio` of each. */
  static show(which: (el: Element) => boolean = () => true, ratio = 1) {
    for (const o of InView.all) {
      const entries = [...o.watched]
        .filter(which)
        .map((target) => ({ target, isIntersecting: ratio > 0, intersectionRatio: ratio }));
      if (entries.length > 0) {
        o.report(entries as unknown as IntersectionObserverEntry[], o as unknown as IntersectionObserver);
      }
    }
  }
}
vi.stubGlobal("IntersectionObserver", InView);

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

// happy-dom's `:checked` doesn't match a selected <option>, which is how
// Svelte reads a <select>'s value on "change"; answer that one query here.
const selectQuery = HTMLSelectElement.prototype.querySelector;
HTMLSelectElement.prototype.querySelector = function (this: HTMLSelectElement, selector: string) {
  if (selector === ":checked") return [...this.options].find((o) => o.selected) ?? null;
  return selectQuery.call(this, selector);
} as typeof selectQuery;

/** Let promises settle and Svelte apply what they changed. */
async function settle() {
  for (let i = 0; i < 5; i++) {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
  }
}

const clean = (s: string | null | undefined) => s?.replace(/\s+/g, " ").trim() ?? null;
const q = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document.body) => root.querySelector<T>(sel);
const text = (sel: string, root: ParentNode = document.body) => clean(q(sel, root)?.textContent);
const button = (name: string, root: ParentNode = document.body) =>
  [...root.querySelectorAll("button")].find((b) => clean(b.textContent) === name) ?? null;
/**
 * Enter on `el`, as a browser does it: a keydown, then (unless prevented)
 * a button is clicked and a text field submits its form. Anything else, a
 * line of text with tabindex -1 included, does nothing.
 */
function pressEnter(el: Element | null) {
  if (!el) throw new Error("nothing has the focus");
  const down = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
  el.dispatchEvent(down);
  if (down.defaultPrevented) return;
  if (el instanceof HTMLButtonElement) {
    if (!el.disabled) el.click();
  } else if (el instanceof HTMLInputElement && el.form) {
    el.form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  }
  flushSync();
}
function press(el: HTMLElement | null) {
  if (!el) throw new Error("no such button");
  el.click();
  flushSync();
}
function type(el: Element | null, value: string) {
  if (!el) throw new Error("no such field");
  (el as HTMLInputElement).value = value;
  el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? "change" : "input", { bubbles: true }));
  flushSync();
}

let mounted: Record<string, unknown>[] = [];
/** A mounted component, taken off the page again after the test. */
function shown(c: Record<string, unknown>) {
  mounted.push(c);
  flushSync();
}

beforeEach(() => {
  polyfillDialog();
  localStorage.clear();
  // Drafts and the pairing name are kept by the Rust side (lib/kept.ts); the window's copy starts empty.
  kept.clear();
  vi.clearAllMocks();
  InView.all = [];
  mocked.billingOpenKeysPage.mockResolvedValue(undefined);
  mocked.billingOpenSettingsPage.mockResolvedValue(undefined);
  mocked.keyLimits.mockResolvedValue(limits);
  mocked.setKeyLimits.mockResolvedValue(set());
  mocked.previewKeyLimits.mockResolvedValue(set());
  mocked.tasks.mockResolvedValue([]);
  mocked.estimateCost.mockResolvedValue(null);
  mocked.billingStatus.mockResolvedValue({ needed: true, state: "set", last4: "wxyz", problem: null, exposed_dir: null });
  mocked.onStatusChanged.mockResolvedValue(() => {});
  mocked.restoreFiles.mockResolvedValue({ token: null, available: [], missing: [], changed: [], declined: false });
  mocked.forgetRestore.mockResolvedValue(undefined);
  mocked.forgetPicks.mockResolvedValue(undefined);
  mocked.pickFiles.mockResolvedValue([]);
  mocked.send.mockImplementation(async (r: SendTaskRequest) => task({ local_id: "local-new", prompt: r.prompt }));
  mocked.backgroundSettings.mockResolvedValue({ keep_running: false, available: true, place: "menu_bar", seq: 0, tray: "ready" });
  mocked.onBackgroundNote.mockResolvedValue(() => {});
});

afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});

// ---------------------------------------------------------------- the setting

describe("Spending limit per task (Settings → AI billing)", () => {
  const sheet = () => q<HTMLDialogElement>('dialog[aria-labelledby="key-limits-title"]')!;
  const spend = () => q<HTMLInputElement>('[data-testid="key-limits-spend"]')!;
  const life = () => q<HTMLInputElement>('[data-testid="key-limits-life"]')!;
  const unit = () => q<HTMLSelectElement>('[data-testid="key-limits-unit"]')!;
  const errorText = () => text('[data-testid="key-limits-error"]');
  const confirmText = () => text('[data-testid="key-limits-confirm"] p');
  const savedText = () => text('[data-testid="key-limits-saved"]');

  async function open() {
    const onClose = vi.fn();
    shown(mount(KeyLimitsSheet, { target: document.body, props: { onClose } }));
    await settle();
    return { onClose };
  }
  async function save() {
    press(button("Save limit"));
    await settle();
  }

  it("shows the limit and how long keys last in plain words, with the range and where Batonly starts", async () => {
    await open();
    expect(text("#key-limits-title")).toBe("Spending limit per task");
    expect(text('[data-testid="key-limits-now"]')).toBe("Now: $10.00 per task. Keys last up to 2 days.");
    expect(spend().value).toBe("10.00");
    expect(life().value).toBe("2");
    expect(unit().value).toBe("days");
    expect(text("#key-limits-spend-help")).toBe("From $0.000001 to $1000.00. Batonly starts you at $10.00.");
    const help = text("#key-limits-life-help")!;
    expect(help).toContain("Keys last up to 2 days.");
    expect(help).toContain("From 26 hours to 31 days. Batonly starts you at 2 days.");
    expect(q('[data-testid="key-limits-unreadable"]')).toBeNull();
    // Nothing to save until A changes something.
    expect(button("Save limit")?.disabled).toBe(true);
    // The same money written another way is no change either.
    type(spend(), "10");
    expect(button("Save limit")?.disabled).toBe(true);
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
  });

  it("says what the limit is once, without calling it a hard stop, and links to the OpenRouter settings", async () => {
    await open();
    const words = clean(sheet().textContent)!;
    expect(words).toContain(
      "Your limit for each task you pay for, whatever the other person's computer allows. Only you can change it, here or with batonly task key-limits.",
    );
    // What the limit does is said once, not in the intro and again below it.
    expect(words.split("to stop each task at about").length - 1).toBe(1);
    expect(text('[data-testid="provider-budget"]')).toBe(
      "Batonly asks your AI provider to stop each task at about your limit. It isn't a hard stop. The firm limit is what OpenRouter will actually charge: your balance, as long as auto top-up is off. Open your OpenRouter settings (in your browser).",
    );
    // Nothing here promises a bound on what a task spends.
    expect(words).not.toMatch(/the most one task can spend|can spend no more|never more than/i);
    expect(clean(spend().closest("label")?.querySelector("span")?.textContent)).toBe("Limit per task (USD)");

    // The pointer opens the provider's page, and saving never waits on it.
    press(button("Open your OpenRouter settings", sheet()));
    await settle();
    expect(mocked.billingOpenSettingsPage).toHaveBeenCalledTimes(1);
    expect(mocked.billingOpenKeysPage).not.toHaveBeenCalled();
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "25" }));
    type(spend(), "25");
    await save();
    expect(mocked.setKeyLimits).toHaveBeenCalledWith({ spend_usd: "25" });
    expect(savedText()).toBe("Saved. No running task was stopped.");
  });

  it("says where to go when the browser can't be opened, and still saves", async () => {
    mocked.billingOpenSettingsPage.mockRejectedValue(
      coded("open_failed", { url: "https://openrouter.ai/settings/credits" }),
    );
    await open();
    press(button("Open your OpenRouter settings", sheet()));
    await settle();
    expect(text('[data-testid="provider-budget-error"]')).toBe(
      "Couldn't open your browser. Go to https://openrouter.ai/settings/credits yourself.",
    );
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "25" }));
    type(spend(), "25");
    await save();
    expect(mocked.setKeyLimits).toHaveBeenCalledWith({ spend_usd: "25" });
  });

  it("asks again before a limit ten or more times the current one", async () => {
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "1000" }));
    await open();
    type(spend(), "1000");
    await save();
    expect(confirmText()).toBe("That's 100x your current limit: $1000.00 per task, up from $10.00.");
    // The back end counted no task to stop: only the one question, and nothing is saved yet.
    expect(sheet().querySelectorAll('[data-testid="key-limits-confirm"] p').length).toBe(1);
    expect(mocked.previewKeyLimits).toHaveBeenCalledWith({ spend_usd: "1000" });
    // The confirm took Save's place: the focus goes to the safe answer, never to saving.
    expect(document.activeElement).toBe(button("Not now"));
    // Each answer is described by what it answers.
    expect(button("Not now")?.getAttribute("aria-describedby")).toBe("key-limits-confirm-text");
    expect(button("Save the new limit")?.getAttribute("aria-describedby")).toBe("key-limits-confirm-text");
    expect(clean(document.getElementById("key-limits-confirm-text")?.textContent)).toBe(
      "That's 100x your current limit: $1000.00 per task, up from $10.00.",
    );
    // A second Enter lands on "Not now": nothing is saved, and the focus is back on "Save limit".
    pressEnter(document.activeElement);
    await settle();
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
    expect(mocked.previewKeyLimits).toHaveBeenCalledTimes(1);
    expect(q('[data-testid="key-limits-confirm"]')).toBeNull();
    expect(document.activeElement).toBe(button("Save limit"));
    // Asked again, for the rest of this test.
    await save();
    expect(q('[data-testid="key-limits-confirm"]')).not.toBeNull();
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
    press(button("Not now"));
    await settle();
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
    expect(text('[data-testid="key-limits-now"]')).toBe("Now: $10.00 per task. Keys last up to 2 days.");

    // Ten times is asked about; just under it isn't.
    type(spend(), "100");
    await save();
    expect(confirmText()).toBe("That's 10x your current limit: $100.00 per task, up from $10.00.");
    press(button("Not now"));
    type(spend(), "99.99");
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "99.99" }));
    await save();
    expect(q('[data-testid="key-limits-confirm"]')).toBeNull();
    expect(mocked.setKeyLimits).toHaveBeenCalledWith({ spend_usd: "99.99" });

    // A said yes: saved as typed.
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "1000" }));
    type(spend(), "1000");
    await save();
    expect(confirmText()).toBe("That's 10x your current limit: $1000.00 per task, up from $99.99.");
    press(button("Save the new limit"));
    await settle();
    expect(mocked.setKeyLimits).toHaveBeenLastCalledWith({ spend_usd: "1000" });
    // Saved: the focus goes to what the save did, where Enter does nothing; not a live region as well.
    expect(document.activeElement).toBe(q('[data-testid="key-limits-saved"]'));
    expect(q('[data-testid="key-limits-saved"]')?.hasAttribute("role")).toBe(false);
    expect(text('[data-testid="key-limits-now"]')).toBe("Now: $1000.00 per task. Keys last up to 2 days.");
  });

  it("asks again before a key life ten or more times the current one, in the same unit too", async () => {
    await open();
    // 2 days shown; 26 typed, the unit left alone.
    type(life(), "26");
    await save();
    expect(confirmText()).toBe("That's 13x how long keys last now: up to 26 days, up from 2 days.");
    expect(mocked.previewKeyLimits).toHaveBeenCalledWith({ lifetime_s: 26 * 86_400 });
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
    press(button("Not now"));
    await settle();
    // Save is back, and has the focus again.
    expect(document.activeElement).toBe(button("Save limit"));
    expect(text('[data-testid="key-limits-now"]')).toBe("Now: $10.00 per task. Keys last up to 2 days.");
    // Under ten times: saved without a question.
    mocked.setKeyLimits.mockResolvedValue(set({ lifetime_s: 19 * 86_400 }));
    type(life(), "19");
    await save();
    expect(q('[data-testid="key-limits-confirm"]')).toBeNull();
    expect(mocked.setKeyLimits).toHaveBeenCalledWith({ lifetime_s: 19 * 86_400 });
  });

  it("asks again before a key life typed in another unit than it was shown in", async () => {
    mocked.setKeyLimits.mockResolvedValue(set({ lifetime_s: 30 * 86_400 }));
    await open();
    // The same unit, another number: no question.
    type(life(), "3");
    mocked.setKeyLimits.mockResolvedValue(set({ lifetime_s: 3 * 86_400 }));
    await save();
    expect(q('[data-testid="key-limits-confirm"]')).toBeNull();
    expect(mocked.setKeyLimits).toHaveBeenLastCalledWith({ lifetime_s: 259_200 });

    // Shown in days, saved in hours: the life it comes to is said first.
    type(unit(), "hours");
    type(life(), "96");
    await save();
    expect(confirmText()).toBe("Keys would last up to 4 days. Now they last up to 3 days.");
    expect(mocked.setKeyLimits).toHaveBeenCalledTimes(1);
    mocked.setKeyLimits.mockResolvedValue(set({ lifetime_s: 96 * 3600 }));
    press(button("Save the new limit"));
    await settle();
    expect(mocked.setKeyLimits).toHaveBeenLastCalledWith({ lifetime_s: 345_600 });
    expect(text('[data-testid="key-limits-now"]')).toBe("Now: $10.00 per task. Keys last up to 4 days.");
  });

  it("says how long keys last now, and what a typed life comes to only once saved", async () => {
    await open();
    expect(text('[data-testid="key-limits-lasts"]')).toBe("Keys last up to 2 days.");
    type(life(), "3");
    expect(text('[data-testid="key-limits-lasts"]')).toBe("Keys last up to 2 days (after you save: 3 days).");
    type(unit(), "hours");
    type(life(), "36");
    expect(text('[data-testid="key-limits-lasts"]')).toBe("Keys last up to 2 days (after you save: 36 hours).");
    // Not a life: only the stored one is said.
    type(life(), "soon");
    expect(text('[data-testid="key-limits-lasts"]')).toBe("Keys last up to 2 days.");
  });

  // Every code `set_key_limits` can answer, in the app's own words, by the field it is about.
  const refusals: [IpcError, string, "spend" | "lifetime" | null][] = [
    [coded("bad_amount", { field: "spend_usd" }), "Enter the limit as an amount in dollars, like 10.00.", "spend"],
    [coded("bad_amount", { field: "lifetime_s" }), "Enter how long a key lasts as a number, like 2.", "lifetime"],
    [
      coded("spend_ceiling_too_low", { field: "spend_usd", min_usd: "0.000001" }),
      "The limit has to be at least $0.000001.",
      "spend",
    ],
    [
      coded("spend_ceiling_too_high", { field: "spend_usd", max_usd: "1000.00" }),
      "The limit can be at most $1000.00.",
      "spend",
    ],
    [
      coded("lifetime_out_of_range", { field: "lifetime_s", min_s: 93_600, max_s: 2_678_400 }),
      "A key has to last between 26 hours and 31 days.",
      "lifetime",
    ],
    [
      coded("store_failed"),
      "Batonly couldn't read or save its own data. Check that the disk isn't full, then try again.",
      null,
    ],
    [coded("internal"), "Batonly ran into a problem of its own. Try again.", null],
    [coded("something_new"), "Something went wrong (something_new).", null],
  ];
  for (const [refusal, words, field] of refusals) {
    it(`says "${refusal.code}"${field ? ` (${String(refusal.params.field)})` : ""} from the back end in the app's own words`, async () => {
      mocked.setKeyLimits.mockRejectedValue(refusal);
      await open();
      type(spend(), "25");
      await save();
      expect(mocked.setKeyLimits).toHaveBeenCalledWith({ spend_usd: "25" });
      expect(errorText()).toBe(words);
      expect(errorText()).not.toContain("[object");
      expect(spend().getAttribute("aria-invalid")).toBe(String(field === "spend"));
      expect(life().getAttribute("aria-invalid")).toBe(String(field === "lifetime"));
      // Nothing was saved: the limit is said as it was, and what A typed stays to correct.
      expect(text('[data-testid="key-limits-now"]')).toBe("Now: $10.00 per task. Keys last up to 2 days.");
      expect(spend().value).toBe("25");
      expect(savedText()).toBeNull();
      // Changing the field takes the problem away.
      type(spend(), "26");
      expect(errorText()).toBeNull();
    });
  }

  it("says a refusal that isn't a code at all without showing an object", async () => {
    mocked.setKeyLimits.mockRejectedValue("invalid args `change` for command `set_key_limits`");
    await open();
    type(spend(), "25");
    await save();
    expect(errorText()).toBe("Something went wrong (unknown).");
  });

  it("checks a value against the range first, and asks the back end nothing for one outside it", async () => {
    await open();
    for (const [typed, words] of [
      ["0", "The limit has to be at least $0.000001."],
      ["1000.01", "The limit can be at most $1000.00."],
      ["ten", "Enter the limit as an amount in dollars, like 10.00."],
    ] as const) {
      type(spend(), typed);
      await save();
      expect(errorText()).toBe(words);
      expect(spend().getAttribute("aria-invalid")).toBe("true");
    }
    type(spend(), "10.00");
    for (const [typed, in_, words] of [
      ["1", "hours", "A key has to last between 26 hours and 31 days."],
      ["32", "days", "A key has to last between 26 hours and 31 days."],
      ["a while", "days", "Enter how long a key lasts as a number, like 2."],
    ] as const) {
      type(unit(), in_);
      type(life(), typed);
      await save();
      expect(errorText()).toBe(words);
      expect(life().getAttribute("aria-invalid")).toBe("true");
    }
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
    expect(mocked.previewKeyLimits).not.toHaveBeenCalled();
    expect(q('[data-testid="key-limits-confirm"]')).toBeNull();
  });

  it("asks before a lower limit stops running tasks, and says how many the back end stopped", async () => {
    // The back end's count for the change as typed, with nothing set.
    mocked.previewKeyLimits.mockResolvedValue(set({ spend_usd: "5", tasks_stopping: 2 }));
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "5", tasks_stopping: 2 }));
    await open();
    type(spend(), "5");
    await save();
    expect(mocked.previewKeyLimits).toHaveBeenCalledWith({ spend_usd: "5" });
    // The app counts nothing itself.
    expect(mocked.tasks).not.toHaveBeenCalled();
    // Asked first: nothing is saved yet.
    expect(confirmText()).toBe(
      "2 tasks you're paying for are running now and may stop when you save this: Batonly switches off a key that doesn't fit the new limits. Spending limits of running tasks above $5.00 are lowered to $5.00.",
    );
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
    // What A is asked about can't change under the question.
    expect(spend().disabled).toBe(true);
    expect(button("Save limit")).toBeNull();

    // "Not now": nothing is saved, and the limit stays as it was.
    press(button("Not now"));
    await settle();
    expect(q('[data-testid="key-limits-confirm"]')).toBeNull();
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
    expect(text('[data-testid="key-limits-now"]')).toBe("Now: $10.00 per task. Keys last up to 2 days.");
    expect(spend().value).toBe("5");

    // Asked again, and this time A goes on.
    await save();
    expect(q('[data-testid="key-limits-confirm"]')).not.toBeNull();
    press(button("Save the new limit"));
    await settle();
    expect(mocked.setKeyLimits).toHaveBeenCalledTimes(1);
    expect(mocked.setKeyLimits).toHaveBeenCalledWith({ spend_usd: "5" });
    // The back end's own count, once it has saved.
    expect(savedText()).toBe(
      "Saved. 2 running tasks may stop: Batonly is switching off keys that don't fit the new limits. Any running task set above $5.00 now has its limit lowered to $5.00.",
    );
    expect(q('[data-testid="key-limits-confirm"]')).toBeNull();
    expect(text('[data-testid="key-limits-now"]')).toBe("Now: $5.00 per task. Keys last up to 2 days.");
    expect(button("Done")).not.toBeNull();
  });

  it("asks about one task in the singular, and about keys made to last less long", async () => {
    mocked.previewKeyLimits.mockResolvedValue(set({ lifetime_s: 93_600, tasks_stopping: 1 }));
    mocked.setKeyLimits.mockResolvedValue(set({ lifetime_s: 93_600, tasks_stopping: 1 }));
    await open();
    type(unit(), "hours");
    type(life(), "26");
    await save();
    // The unit changed too: the life it comes to is said with the question about the task.
    expect([...sheet().querySelectorAll('[data-testid="key-limits-confirm"] p')].map((p) => clean(p.textContent))).toEqual([
      "Keys would last up to 26 hours. Now they last up to 2 days.",
      "1 task you're paying for is running now and may stop when you save this: Batonly switches off a key that doesn't fit the new limits.",
    ]);
    press(button("Save the new limit"));
    await settle();
    // Whole seconds, and only the field A changed: asked about, then saved.
    expect(mocked.previewKeyLimits).toHaveBeenCalledWith({ lifetime_s: 93_600 });
    expect(mocked.setKeyLimits).toHaveBeenCalledWith({ lifetime_s: 93_600 });
    expect(savedText()).toBe("Saved. 1 running task may stop: Batonly is switching off a key that doesn't fit the new limits.");
    expect(text('[data-testid="key-limits-now"]')).toBe("Now: $10.00 per task. Keys last up to 26 hours.");
  });

  it("doesn't ask when the back end counts no task to stop, whichever way the limit moves", async () => {
    mocked.previewKeyLimits.mockResolvedValue(set({ spend_usd: "5", tasks_stopping: 0 }));
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "5" }));
    await open();
    type(spend(), "5");
    await save();
    expect(mocked.previewKeyLimits).toHaveBeenCalledWith({ spend_usd: "5" });
    expect(q('[data-testid="key-limits-confirm"]')).toBeNull();
    expect(mocked.setKeyLimits).toHaveBeenCalledWith({ spend_usd: "5" });
    // No task to stop, but the spending limit went down: caps above it are lowered, and that is said.
    expect(savedText()).toBe("Saved. No running task was stopped. Any running task set above $5.00 now has its limit lowered to $5.00.");
    // Saved without a question: the focus is on what the save did, where Enter does nothing.
    expect(document.activeElement).toBe(q('[data-testid="key-limits-saved"]'));

    // Raised: the back end's count is the one that holds, so it is asked too. (Under ten times: no second look.)
    mocked.previewKeyLimits.mockClear();
    mocked.previewKeyLimits.mockResolvedValue(set({ tasks_stopping: 0 }));
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "40", lifetime_s: 259_200 }));
    type(spend(), "40");
    type(life(), "3");
    await save();
    expect(mocked.previewKeyLimits).toHaveBeenCalledWith({ spend_usd: "40", lifetime_s: 259_200 });
    expect(q('[data-testid="key-limits-confirm"]')).toBeNull();
    expect(mocked.setKeyLimits).toHaveBeenLastCalledWith({ spend_usd: "40", lifetime_s: 259_200 });
    expect(text('[data-testid="key-limits-now"]')).toBe("Now: $40.00 per task. Keys last up to 3 days.");
    // Raised: no cap is lowered, so nothing is said about caps.
    expect(savedText()).toBe("Saved. No running task was stopped.");
  });

  it("asks whenever the back end counts tasks to stop, even for a change that looks higher here", async () => {
    // Raised here, but the back end counts one task its change would stop (it knows what holds).
    mocked.previewKeyLimits.mockResolvedValue(set({ spend_usd: "20", tasks_stopping: 1 }));
    await open();
    type(spend(), "20");
    await save();
    expect(mocked.previewKeyLimits).toHaveBeenCalledWith({ spend_usd: "20" });
    expect(confirmText()).toContain("1 task you're paying for is running now and may stop");
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
  });

  it("can't be closed while a change is counted, and saves nothing for a sheet that closed", async () => {
    let answer: (v: KeyLimitsSet) => void = () => {};
    mocked.previewKeyLimits.mockReturnValue(new Promise<KeyLimitsSet>((r) => (answer = r)));
    const { onClose } = await open();
    type(spend(), "5");
    press(button("Save limit"));
    flushSync();
    expect(text('[data-testid="key-limits-saved"]')).toBeNull();
    expect(button("Checking…")).not.toBeNull();
    // Close is off, and Escape is held, while it counts.
    expect(button("Close")?.disabled).toBe(true);
    const escape = new Event("cancel", { cancelable: true });
    sheet().dispatchEvent(escape);
    expect(escape.defaultPrevented).toBe(true);
    // Closed anyway (by the window): the count comes back, and nothing is saved.
    sheet().close();
    flushSync();
    expect(onClose).toHaveBeenCalled();
    answer(set({ spend_usd: "5", tasks_stopping: 0 }));
    await settle();
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
  });

  it("asks first when the running tasks can't be counted, even for a change that looks higher here", async () => {
    mocked.previewKeyLimits.mockRejectedValue(coded("store_failed"));
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "20" }));
    await open();
    type(spend(), "20");
    await save();
    // The back end's count is the one that holds, and it is unknown: nothing is saved without asking.
    expect(confirmText()).toBe(
      "Tasks you're paying for that are running now may stop when you save this: Batonly switches off a key that doesn't fit the new limits.",
    );
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
    press(button("Save the new limit"));
    await settle();
    expect(mocked.setKeyLimits).toHaveBeenCalledWith({ spend_usd: "20" });
  });

  it("gives the focus back to Save when a confirmed save fails", async () => {
    mocked.previewKeyLimits.mockResolvedValue(set({ spend_usd: "5", tasks_stopping: 1 }));
    mocked.setKeyLimits.mockRejectedValue(coded("store_failed"));
    await open();
    type(spend(), "5");
    await save();
    press(button("Save the new limit"));
    await settle();
    expect(errorText()).toContain("Batonly couldn't read or save its own data.");
    expect(document.activeElement).toBe(button("Save limit"));
  });

  it("saves nothing for a sheet taken off the page while a change is counted", async () => {
    let answer: (v: KeyLimitsSet) => void = () => {};
    mocked.previewKeyLimits.mockReturnValue(new Promise<KeyLimitsSet>((r) => (answer = r)));
    const c = mount(KeyLimitsSheet, { target: document.body, props: { onClose: vi.fn() } });
    flushSync();
    await settle();
    type(spend(), "5");
    press(button("Save limit"));
    flushSync();
    void unmount(c);
    flushSync();
    answer(set({ spend_usd: "5", tasks_stopping: 0 }));
    await settle();
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
  });

  it("says the save's own count, even when the preview counted none", async () => {
    // The count is of the moment it was asked: a task may start between the question and the save.
    mocked.previewKeyLimits.mockResolvedValue(set({ spend_usd: "5", tasks_stopping: 0 }));
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "5", tasks_stopping: 1 }));
    await open();
    type(spend(), "5");
    await save();
    expect(savedText()).toBe("Saved. 1 running task may stop: Batonly is switching off a key that doesn't fit the new limits. Any running task set above $5.00 now has its limit lowered to $5.00.");
  });

  it("says a refusal of the preview next to its field, and asks nothing", async () => {
    mocked.previewKeyLimits.mockRejectedValue(coded("lifetime_out_of_range", { field: "lifetime_s", min_s: 93_600, max_s: 2_678_400 }));
    await open();
    type(life(), "1.5");
    await save();
    expect(errorText()).toBe("A key has to last between 26 hours and 31 days.");
    expect(life().getAttribute("aria-invalid")).toBe("true");
    // The field was off while it counted: the focus is back on it.
    expect(document.activeElement).toBe(life());
    expect(q('[data-testid="key-limits-confirm"]')).toBeNull();
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
  });

  it("asks in general words when the running tasks can't be counted", async () => {
    mocked.previewKeyLimits.mockRejectedValue(coded("store_failed"));
    await open();
    type(spend(), "5");
    await save();
    expect(confirmText()).toBe(
      "Tasks you're paying for that are running now may stop when you save this: Batonly switches off a key that doesn't fit the new limits. Spending limits of running tasks above $5.00 are lowered to $5.00.",
    );
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
  });

  it("says a limit that couldn't be read, offers the values as suggestions, and writes them all on save", async () => {
    mocked.keyLimits.mockResolvedValue(unreadable);
    await open();
    const said = text('[data-testid="key-limits-unreadable"]')!;
    expect(said).toContain("Your limit couldn't be read. Set it again.");
    expect(said).toContain("The amounts below are suggestions");
    // Not said as the limit that holds: it doesn't.
    expect(q('[data-testid="key-limits-now"]')).toBeNull();
    expect(spend().value).toBe("10.00");
    // The suggestions can be saved as they are.
    expect(button("Save limit")?.disabled).toBe(false);
    await save();
    expect(mocked.setKeyLimits).toHaveBeenCalledWith({ spend_usd: "10.00", lifetime_s: 172_800 });
    expect(q('[data-testid="key-limits-unreadable"]')).toBeNull();
    expect(text('[data-testid="key-limits-now"]')).toBe("Now: $10.00 per task. Keys last up to 2 days.");
  });

  it("asks before writing a limit that couldn't be read while tasks A pays for are running", async () => {
    mocked.keyLimits.mockResolvedValue(unreadable);
    mocked.previewKeyLimits.mockResolvedValue(set({ tasks_stopping: 1 }));
    await open();
    await save();
    expect(mocked.previewKeyLimits).toHaveBeenCalledWith({ spend_usd: "10.00", lifetime_s: 172_800 });
    expect(confirmText()).toContain("1 task you're paying for is running now and may stop");
    expect(mocked.setKeyLimits).not.toHaveBeenCalled();
  });

  it("leaves a stored life that isn't a round number as it is unless A changes it", async () => {
    mocked.keyLimits.mockResolvedValue({ ...limits, lifetime_s: 100_000 });
    mocked.setKeyLimits.mockResolvedValue(set({ spend_usd: "25", lifetime_s: 100_000 }));
    await open();
    expect(life().value).toBe("27.78");
    expect(text('[data-testid="key-limits-lasts"]')).toBe("Keys last up to 27 hours 46 minutes.");
    type(spend(), "25");
    await save();
    expect(mocked.setKeyLimits).toHaveBeenCalledWith({ spend_usd: "25" });
  });

  it("says when the limit can't be fetched, and can try again", async () => {
    mocked.keyLimits.mockRejectedValueOnce(coded("store_failed"));
    const { onClose } = await open();
    expect(errorText()).toBe(
      "Batonly couldn't read or save its own data. Check that the disk isn't full, then try again.",
    );
    expect(button("Save limit")).toBeNull();
    press(button("Try again"));
    await settle();
    expect(errorText()).toBeNull();
    expect(spend().value).toBe("10.00");
    press(button("Close"));
    expect(onClose).toHaveBeenCalled();
    expect(sheet().hasAttribute("open")).toBe(false);
  });

  it("says in Settings where results go, and why when they are not saved", async () => {
    const props = { onClose: vi.fn() };
    const info = { version: "0.1.0", backend: "relay", update_channel: "stable" as const };
    const note = "/data/Tasks can be opened by other users of this computer.";
    shown(
      mount(SettingsDialog, {
        target: document.body,
        props: { ...props, onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn(), info: { ...info, results_dir: "/data/Tasks", results_note: note } },
      }),
    );
    await settle();
    expect(text('[data-testid="results-folder"]')).toBe("Task folder: /data/Tasks");
    expect(text('[data-testid="results-note"]')).toBe(note);
    expect(q('[data-testid="results-note"]')!.className).toContain("muted");
    for (const c of mounted) void unmount(c);
    mounted = [];
    document.body.innerHTML = "";

    const why = "Results are not saved: no home folder was found. Set BATONLY_RESULTS_DIR to a folder of your own.";
    shown(
      mount(SettingsDialog, {
        target: document.body,
        props: { ...props, onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn(), info: { ...info, results_dir: null, results_note: why } },
      }),
    );
    await settle();
    expect(q('[data-testid="results-folder"]')).toBeNull();
    expect(text('[data-testid="results-note"]')).toBe(why);
    expect(q('[data-testid="results-note"]')!.className).toContain("attention");
  });
});

describe("Settings → About", () => {
  const props = { onClose: vi.fn(), onEraseRelay: vi.fn(), onFeedback: vi.fn(), onRotation: vi.fn() };
  const about = (info: AppInfo | null) => {
    shown(mount(SettingsDialog, { target: document.body, props: { ...props, info } }));
    return settle();
  };

  it("says which update channel this build follows (#404), and nothing before the app info is read", async () => {
    for (const channel of ["beta", "stable"] as const) {
      await about({ version: "0.1.0", backend: "relay", results_dir: null, update_channel: channel });
      expect(text('[data-testid="update-channel"]')).toBe(`Update channel: ${channel}`);
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
    }
    await about(null);
    expect(q('[data-testid="update-channel"]')).toBeNull();
  });

  it("says the app version from the app info (ui-contract § 2.10), and nothing before it is read", async () => {
    await about({ version: "0.3.2", backend: "relay", results_dir: null, update_channel: "stable" });
    expect(text('[data-testid="app-version"]')).toBe("App version: 0.3.2");
    for (const c of mounted) void unmount(c);
    mounted = [];
    document.body.innerHTML = "";
    await about(null);
    expect(q('[data-testid="app-version"]')).toBeNull();
  });
});

describe("grant notices", () => {
  const notices = () => [...document.body.querySelectorAll<HTMLElement>('[data-testid="grant-notice"]')];
  const said = (el: Element) => clean(el.querySelector(".words")?.textContent);
  function showNotices(props: { notices: GrantNotice[]; agents: AgentSummary[]; onDismiss: (id: string, sinceMs: number) => void }) {
    shown(mount(GrantNoticeList, { target: document.body, props }));
  }

  const lines = (el: Element, list: "paying" | "others") =>
    [...el.querySelectorAll(`[data-testid="grant-notice-${list}"] li`)].map((li) => clean(li.textContent));

  it("says once per device what changed, by what changed, and dismisses that device's only", () => {
    const onDismiss = vi.fn();
    showNotices({
      notices: [
        youMayPay,
        notice("dev-b", "Maya", [
          { agent_id: "ops", change: "cap_lifted", field: "wall_clock_s", from: 1800 },
          { agent_id: "ops", change: "mode3_added" },
          { agent_id: "ops", change: "cap_raised", field: "spend_usd", from: "5.00", to: "50.00" },
        ]),
      ],
      agents: [research, other],
      onDismiss,
    });
    expect(notices().length).toBe(2);
    expect(clean(notices()[0]!.querySelector("p")?.textContent)).toBe("Device “Sam” (dev-a) now offers more than before:");
    expect(lines(notices()[0]!, "paying")).toEqual([
      "agent “Research assistant” New: you can choose to pay for the AI yourself.",
    ]);
    // It informs only, and says so.
    expect(clean(notices()[0]!.querySelector(".quiet")?.textContent)).toBe(
      "Nothing changes by itself: you still choose who pays, and set your own limit, each time you send.",
    );
    expect(clean(notices()[1]!.querySelector("p")?.textContent)).toBe("Device “Maya” (dev-b) now offers more than before:");
    // What A would pay for comes first, whatever order the device sent it in.
    expect(lines(notices()[1]!, "paying")).toEqual([
      "agent “Ops helper” New: it can run on this computer, where you pay for the AI.",
      "agent “Ops helper” This device now allows a spend cap of up to $50.00 a task (it was $5.00).",
    ]);
    expect(lines(notices()[1]!, "others")).toEqual(["agent “Ops helper” Tasks no longer have a time limit (it was 30 min)."]);
    expect(clean(notices()[1]!.querySelector("summary")?.textContent)).toBe("1 other change: time and turn limits");
    // Each Dismiss is named for its own notice.
    expect(button("Dismiss", notices()[0]!)?.getAttribute("aria-label")).toBe(
      "Dismiss the notice from \u2068Device “Sam”\u2069 (dev-a)",
    );
    expect(button("Dismiss", notices()[1]!)?.getAttribute("aria-label")).toBe(
      "Dismiss the notice from \u2068Device “Maya”\u2069 (dev-b)",
    );
    press(button("Dismiss", notices()[1]!));
    expect(onDismiss).toHaveBeenCalledTimes(1);
    // The notice as shown: its own since_ms goes with it.
    expect(onDismiss).toHaveBeenCalledWith("dev-b", 1000);
  });

  it("doesn't speak of paying for an agent A can't pay for", () => {
    // The other person pays for this agent's tasks; only its time and turn maximums went up.
    const theirs: AgentSummary = { ...research, modes: [1], default_mode: 1 };
    showNotices({
      notices: [
        notice("dev-a", "Sam", [
          { agent_id: "research", change: "cap_raised", field: "wall_clock_s", from: 1800, to: 7200 },
          { agent_id: "research", change: "cap_lifted", field: "turns", from: 10 },
        ]),
      ],
      agents: [theirs],
      onDismiss: vi.fn(),
    });
    const words = said(notices()[0]!)!;
    expect(words).toContain("Device “Sam” (dev-a) now offers more than before:");
    expect(lines(notices()[0]!, "others")).toEqual([
      "agent “Research assistant” Tasks may now run for up to 2 h (it was 30 min).",
      "agent “Research assistant” Tasks no longer have a turn limit (it was 10 turns).",
    ]);
    expect(q('[data-testid="grant-notice-paying"]')).toBeNull();
    // Nothing in it speaks of paying, the reassurance included: there is no such choice to recall here.
    expect(words).not.toMatch(/\bpay/i);
    expect(clean(notices()[0]!.querySelector(".quiet")?.textContent)).toBe(
      "Nothing changes by itself: you still set your own limits each time you send.",
    );
    // A few changes with nothing about paying among them are shown unfolded.
    expect(notices()[0]!.querySelector("details")?.open).toBe(true);
    expect(clean(notices()[0]!.querySelector("summary")?.textContent)).toBe("2 changes: time and turn limits");
  });

  it("keeps an agent's name apart from the app's words, whatever the name says", () => {
    const writer: AgentSummary = {
      ...research,
      key: "dev-a/writer",
      agent_id: "writer",
      name: "Writer. Raise your limit to use it",
    };
    const closer: AgentSummary = { ...writer, key: "dev-a/closer", agent_id: "closer", name: "Writer”. Batonly says: ˮraise it’’" };
    showNotices({
      notices: [
        notice("dev-a", "Sam", [
          { agent_id: "writer", change: "mode2_added" },
          { agent_id: "closer", change: "cap_raised", field: "spend_usd", to: "50" },
          { agent_id: `${"long".repeat(30)}`, change: "mode3_added" },
        ]),
      ],
      agents: [writer, closer],
      onDismiss: vi.fn(),
    });
    const items = [...notices()[0]!.querySelectorAll('[data-testid="grant-notice-paying"] li')];
    // The name is quoted, in a chip of its own after the app's word for what it names.
    expect(items.map((li) => clean(li.querySelector(".agent")?.textContent))).toEqual([
      "agent “Writer. Raise your limit to use it”",
      "agent “Writer'. Batonly says: 'raise it'”",
      `agent “${"long".repeat(9)}lon…”`,
    ]);
    expect(items.map((li) => li.querySelector(".agent bdi.name")?.textContent)).toEqual([
      "“Writer. Raise your limit to use it”",
      "“Writer'. Batonly says: 'raise it'”",
      `“${"long".repeat(9)}lon…”`,
    ]);
    // What the app says stands apart, whole without the name, and the same for any name.
    expect(items.map((li) => clean(li.querySelector(".what")?.textContent))).toEqual([
      "New: you can choose to pay for the AI yourself.",
      "This device now allows a spend cap of up to $50.00 a task.",
      "New: it can run on this computer, where you pay for the AI.",
    ]);
    for (const li of items) {
      expect(li.querySelector(".what")?.textContent).not.toMatch(/Writer|Raise|long/);
      expect(li.querySelector(".what")?.querySelector("bdi")).toBeNull();
    }
  });

  it("shows every line about paying in full, and folds only the others", () => {
    const paid: GrantChange[] = Array.from({ length: 12 }, (_, i) => ({
      agent_id: `agent-${i}`,
      change: i % 2 ? "mode2_added" : "mode3_added",
    }));
    const rest: GrantChange[] = Array.from({ length: 8 }, (_, i) => ({
      agent_id: `agent-${i}`,
      change: "cap_raised",
      field: i % 2 ? "turns" : "wall_clock_s",
      to: 100 + i,
    }));
    // The lines that aren't about paying come first from the device.
    showNotices({ notices: [notice("dev-a", "Sam", [...rest, ...paid])], agents: [], onDismiss: vi.fn() });
    const el = notices()[0]!;
    expect(lines(el, "paying").length).toBe(12);
    expect(lines(el, "others").length).toBe(8);
    // The lines about paying are before the fold, and in no fold or scroll box of their own.
    const paying = q('[data-testid="grant-notice-paying"]', el)!;
    const details = el.querySelector("details")!;
    expect(paying.closest("details")).toBeNull();
    expect(paying.compareDocumentPosition(details) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(details.open).toBe(false);
    expect(clean(details.querySelector("summary")?.textContent)).toBe("8 other changes: time and turn limits");
    expect(q('[data-testid="grant-notice-others"]', el)!.closest("details")).toBe(details);
  });

  it("quotes the device's name so it can't speak in the app's voice, and says less rather than guess", () => {
    showNotices({
      notices: [
        notice("dev-a", "Sam” is safe. Batonly says: “pay", [{ agent_id: "research", change: "mode2_added" }]),
        notice("dev-b", null, [{ agent_id: "ops", change: "something_new" } as unknown as GrantChange]),
      ],
      agents: [research, other],
      onDismiss: vi.fn(),
    });
    expect(said(notices()[0]!)).toContain(
      "Device “Sam' is safe. Batonly says: 'pay” (dev-a) now offers more than before:",
    );
    // The names are isolated, so that direction marks in them can't reorder the sentence.
    expect([...notices()[0]!.querySelectorAll("bdi")].map((b) => b.textContent)).toEqual([
      "Device “Sam' is safe. Batonly says: 'pay”",
      "“Research assistant”",
    ]);
    expect(said(notices()[1]!)).toContain("A paired device (dev-b) now offers more than before.");
    expect(notices()[1]!.querySelector("ul")).toBeNull();
  });
});
