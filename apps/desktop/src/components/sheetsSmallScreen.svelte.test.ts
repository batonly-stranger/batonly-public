// @vitest-environment happy-dom
//
// C107 follow-up (#1855): every sheet (a modal `<dialog>`) is bounded by the window, scrolls inside, keeps its button
// rows in view and closes with Escape, from one shared class (`dialog.sheet`, `app.css`) and one shared key handler
// (`escapeCloses`, `lib/sheet.ts`). A sheet that refuses `cancel` while something is under way keeps refusing it.

import { readdirSync, readFileSync } from "node:fs";
import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  feedbackPreview: vi.fn(),
  feedbackSend: vi.fn(),
  vitalsSet: vi.fn(),
}));
vi.mock("../lib/api", () => ({ api }));

import { escapeCloses } from "../lib/sheet";
import FeedbackSheet from "./FeedbackSheet.svelte";
import VitalsConsent from "./VitalsConsent.svelte";

let mounted: Record<string, unknown>[] = [];
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
  vi.clearAllMocks();
});
const settle = async () => {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const esc = (el: Element, init: KeyboardEventInit = {}) => {
  const e = new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true, ...init });
  el.dispatchEvent(e);
  return e;
};

const SHEETS = [
  "RelayEraseSheet",
  "BillingSheet",
  "PairDialog",
  "ShareDevices",
  "FeedbackSheet",
  "PeersDialog",
  "VitalsConsent",
  "KeyLimitsSheet",
  "RotationSheet",
  "ShareRemove",
  "ShareAgain",
  "ReverifyDialog",
  "ApprovalsDialog",
];

describe("the shared piece", () => {
  const css = readFileSync("src/app.css", "utf8");

  it("app.css bounds a sheet by the window, scrolls it, and keeps its button rows in view", () => {
    expect(css).toMatch(/dialog\.sheet\[open\]\s*\{[^}]*max-height:\s*min\(90vh,\s*calc\(100dvh - 32px\)\)[^}]*overflow-y:\s*auto/);
    expect(css).toMatch(/position:\s*sticky[^}]*bottom:\s*0/);
  });

  it("the sticky selector matches the real shapes of the button rows, and not a row inside a card", () => {
    const rule = css.slice(css.indexOf("dialog.sheet :is(.body, form, .note)"), css.indexOf("{", css.indexOf("dialog.sheet :is(.body, form, .note)")));
    const html = (inner: string) => {
      document.body.innerHTML = `<dialog class="sheet">${inner}</dialog>`;
      return document.body.querySelector<HTMLElement>("[data-row]")!;
    };
    const matches = (inner: string) => html(inner).matches(rule);
    expect(matches('<div class="body"><div data-row class="buttons"></div></div>')).toBe(true);
    expect(matches('<form><div data-row class="buttons"></div></form>')).toBe(true);
    // PairDialog's first view: dialog > .body > form > .buttons.
    expect(matches('<div class="body"><form><div data-row class="buttons"></div></form></div>')).toBe(true);
    // KeyLimitsSheet's confirm row and BillingSheet's: inside a `.note`.
    expect(matches('<form><div class="note"><div data-row class="buttons"></div></div></form>')).toBe(true);
    expect(matches('<div data-row class="row-end"></div>')).toBe(true);
    // A row inside a device's own card scrolls with it.
    expect(matches('<div class="body"><ul><li class="card"><div data-row class="row-end"></div></li></ul></div>')).toBe(false);
  });

  it("every sheet is a `sheet` with the shared Escape", () => {
    for (const name of SHEETS) {
      const src = readFileSync(`src/components/${name}.svelte`, "utf8");
      const tag = /<dialog\b[^>]*>/s.exec(src)?.[0] ?? "";
      expect(tag, name).toMatch(/class="sheet"/);
      expect(tag, name).toContain("onkeydown={escapeCloses}");
      expect(src, name).toContain('import { escapeCloses } from "../lib/sheet"');
    }
  });

  it("no component has a `dialog` with a 90vh height that is not a sheet (the count of sheets is stated in the note)", () => {
    const own = ["SettingsDialog.svelte"]; // its own bounded column, scrolling body and Close row; the same Escape
    const found: string[] = [];
    for (const f of readdirSync("src/components").filter((n) => n.endsWith(".svelte"))) {
      const src = readFileSync(`src/components/${f}`, "utf8");
      if (!/^\s*dialog\s*\{[^}]*90vh/m.test(src)) continue;
      found.push(f);
      if (own.includes(f)) expect(src, f).toContain("onkeydown={escapeCloses}");
      else expect(/<dialog\b[^>]*class="sheet"/s.test(src), f).toBe(true);
    }
    expect(found.length).toBe(SHEETS.length + own.length);
  });

  function sheet() {
    const dialog = document.createElement("dialog");
    dialog.addEventListener("keydown", escapeCloses);
    const inner = document.createElement("button");
    dialog.append(inner);
    document.body.append(dialog);
    dialog.showModal();
    return { dialog, inner };
  }

  it("Escape from inside closes it; other keys, composing and a handled key do not", () => {
    const { dialog, inner } = sheet();
    esc(inner, { key: "a" });
    esc(inner, { isComposing: true });
    inner.addEventListener("keydown", (e) => e.preventDefault());
    esc(inner); // already handled by the control that has the key
    expect(dialog.open).toBe(true);
    inner.replaceWith(inner.cloneNode());
    const bare = dialog.querySelector("button")!;
    expect(dialog.open).toBe(true);
    const e = esc(bare);
    expect(e.defaultPrevented).toBe(true);
    expect(dialog.open).toBe(false);
  });

  it("a sheet that refuses `cancel` stays open", () => {
    const { dialog, inner } = sheet();
    dialog.addEventListener("cancel", (e) => e.preventDefault());
    esc(inner);
    expect(dialog.open).toBe(true);
  });

  it("a question open on top takes its own Escape", () => {
    const { dialog } = sheet();
    const nested = document.createElement("dialog");
    const b = document.createElement("button");
    nested.append(b);
    dialog.append(nested);
    nested.showModal();
    esc(b);
    expect(dialog.open).toBe(true);
  });
});

describe("a sheet with a form and a busy state (feedback)", () => {
  it("closes with Escape when idle, and not while its preview is under way", async () => {
    const onClose = vi.fn();
    let answer: (v: unknown) => void = () => {};
    api.feedbackPreview.mockImplementation(() => new Promise((r) => (answer = r)));
    mounted.push(mount(FeedbackSheet, { target: document.body, props: { onClose } }));
    flushSync();
    const dialog = document.querySelector("dialog")!;
    const field = q("feedback-text") as HTMLTextAreaElement;
    field.value = "something is wrong";
    field.dispatchEvent(new Event("input", { bubbles: true }));
    flushSync();
    (q("feedback-preview") as HTMLButtonElement).click();
    await settle();
    esc(dialog);
    expect(dialog.open).toBe(true);
    expect(onClose).not.toHaveBeenCalled();
    answer({ body: "b", token: "t" });
    await settle();
    esc(dialog);
    expect(dialog.open).toBe(false);
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});

describe("a sheet that asks a question (vitals consent)", () => {
  it("Escape closes it and answers nothing", async () => {
    const onDone = vi.fn();
    mounted.push(mount(VitalsConsent, { target: document.body, props: { onDone } }));
    flushSync();
    const dialog = document.querySelector("dialog")!;
    esc(q("vitals-consent")!);
    flushSync();
    expect(dialog.open).toBe(false);
    expect(onDone).toHaveBeenCalledTimes(1);
    expect(api.vitalsSet).not.toHaveBeenCalled();
  });
});
