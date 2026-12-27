// @vitest-environment happy-dom
//
// C47 part C: the key step moves to the `sharing` window. The main window's step opens it and goes on when it says
// the step ended; the key box (C16 part 2: the AI key box, Dee's words) is saved there, with one press and no question.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const calls = vi.hoisted(() => ({
  opened: [] as string[],
  closed: 0,
  handler: null as null | ((saved: boolean) => void),
}));
vi.mock("../lib/api", async (importOriginal) => {
  const real = await importOriginal<typeof import("../lib/api")>();
  return {
    ...real,
    api: {
      ...real.api,
      sharingOpen: async (what: string) => {
        calls.opened.push(what);
      },
      sharingClose: async () => {
        calls.closed++;
      },
      onSharingKeyStep: async (h: (saved: boolean) => void) => {
        calls.handler = h;
        return () => {};
      },
    },
  };
});
vi.mock("../lib/shareSetupApi", () => ({ shareSetupApi: { saveKey: vi.fn() } }));

import { KEY_ADD, KEY_LATER } from "../lib/shareSetup";
import * as W from "../lib/aiKey";
import type { SharingView } from "../lib/api";
import { shareSetupApi } from "../lib/shareSetupApi";
import ShareKeyStep from "./ShareKeyStep.svelte";
import SharingWindow from "./SharingWindow.svelte";

let mounted: Record<string, unknown>[] = [];
beforeEach(() => {
  calls.opened = [];
  calls.closed = 0;
  calls.handler = null;
  vi.mocked(shareSetupApi.saveKey).mockReset().mockResolvedValue({ serviceHoldsKey: false });
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});
async function settle() {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    flushSync();
  }
}
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);

describe("the main window's key step (C47 part C)", () => {
  it("opens the sharing window, says only the box's title, and has no field for the key", async () => {
    const onSaved = vi.fn();
    const onLater = vi.fn();
    mounted.push(mount(ShareKeyStep, { target: document.body, props: { onSaved, onLater } }));
    await settle();
    expect(calls.opened).toEqual(["key"]);
    expect(document.body.textContent).toContain(W.TITLE.hermes);
    // "Paste your key here" would be false here: the key is pasted in the other window.
    expect(document.body.textContent).not.toContain(W.FIRST_LINES.hermes[1]);
    expect(document.body.querySelector("input")).toBeNull();
    expect(q("share-key-open")!.textContent).toBe(KEY_ADD);
    expect(q("share-key-step-later")!.textContent).toBe(KEY_LATER);
  });

  it("opens the window again with 'Add the key', goes on with 'Not now', and follows the window's end of the step", async () => {
    const onSaved = vi.fn();
    const onLater = vi.fn();
    mounted.push(mount(ShareKeyStep, { target: document.body, props: { onSaved, onLater } }));
    await settle();
    q("share-key-open")!.click();
    await settle();
    expect(calls.opened).toEqual(["key", "key"]);
    calls.handler!(true);
    expect(onSaved).toHaveBeenCalledTimes(1);
    // Once ended, a later word from the window changes nothing.
    calls.handler!(false);
    q("share-key-step-later")!.click();
    expect(onLater).not.toHaveBeenCalled();
  });

  it("goes on without the key when 'Not now' is pressed here, and the key window closes with the step", async () => {
    const onSaved = vi.fn();
    const onLater = vi.fn();
    const step = mount(ShareKeyStep, { target: document.body, props: { onSaved, onLater } });
    await settle();
    q("share-key-step-later")!.click();
    expect(onLater).toHaveBeenCalledTimes(1);
    expect(onSaved).not.toHaveBeenCalled();
    // The flow moves on and the step goes: so does the key window.
    expect(calls.closed).toBe(0);
    void unmount(step);
    await settle();
    expect(calls.closed).toBe(1);
  });
});

const clean = (t: string | null | undefined) => t?.replace(/\s+/g, " ").trim() ?? "";
function view(v: Partial<SharingView> = {}): () => Promise<SharingView> {
  return async () => ({ view: "key", form: "save", runtime: "hermes", cardLimitUsd: "0.50", ...v });
}
async function windowOn(v: Partial<SharingView> = {}, extra: Record<string, unknown> = {}) {
  const done = vi.fn(async () => {});
  const openPage = vi.fn(async () => {});
  mounted.push(mount(SharingWindow, { target: document.body, props: { done, view: view(v), openPage, ...extra } }));
  await settle();
  return { done, openPage };
}
function typeKey(v: string) {
  const input = q("share-key-input") as HTMLInputElement;
  input.value = v;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  flushSync();
}

describe("the sharing window's key box (C47 part C, C16 part 2)", () => {
  it("saves with one press, no question and no saved screen: the step ends saved", async () => {
    const { done } = await windowOn();
    expect(clean(document.body.textContent)).toContain(W.FIRST_LINES.hermes[0]);
    typeKey("sk-or-v1-abc");
    q("share-key-save")!.click();
    await settle();
    expect(shareSetupApi.saveKey).toHaveBeenCalledExactlyOnceWith("sk-or-v1-abc");
    expect(done).toHaveBeenCalledExactlyOnceWith(true);
    expect(q("share-key-continue")).toBeNull();
  });

  it("ends the step unsaved with Not now", async () => {
    const { done } = await windowOn();
    q("share-key-later")!.click();
    expect(done).toHaveBeenCalledExactlyOnceWith(false);
  });

  it("Hermes, Save form: Dee's words in order, with the figure from Rust and both links", async () => {
    const { openPage } = await windowOn({}, {});
    const t = clean(document.body.textContent);
    const want = [
      W.TITLE.hermes,
      ...W.FIRST_LINES.hermes,
      W.FIELD_LABEL,
      W.FIELD_HINT,
      W.GET_KEY_LINK,
      "Not now",
      "Save",
      W.costLine("long", "0.50"),
      `${W.RULES_LINE} ${W.RULES_LINK}`,
      ...W.LAST_LINES.hermes,
    ];
    let at = 0;
    for (const w of want) {
      const i = t.indexOf(w, at);
      expect(i, w).toBeGreaterThanOrEqual(at);
      at = i + w.length;
    }
    expect(t).toContain("at most US$0.50 each time a friend passes one");
    // Hermes: nobody is moved, and no OpenClaw sign-in is named.
    expect(t).not.toContain(W.LAST_LINES.openclaw[0]);
    expect(t).not.toContain("sign-in");
    q("ai-key-get")!.click();
    q("ai-key-rules")!.click();
    await settle();
    expect(openPage.mock.calls).toEqual([["keys"], ["terms"]]);
  });

  it("OpenClaw, copy form: its title, first and last lines, the one-friend line, and 'Save and copy invite link'", async () => {
    await windowOn({ form: "copy", runtime: "openclaw" });
    const t = clean(document.body.textContent);
    expect(q("ai-key-title")!.textContent).toBe("A second friend needs an AI key");
    for (const l of [...W.FIRST_LINES.openclaw, ...W.LAST_LINES.openclaw]) expect(t).toContain(l);
    expect(t).toContain("Without a key, your agent serves one friend at a time.");
    expect(q("share-key-save")!.textContent).toBe("Save and copy invite link");
    expect(q("share-key-later")!.textContent).toBe("Not now");
  });

  it("Change form: its own title, 'Save' and 'Cancel'", async () => {
    const { done } = await windowOn({ form: "change" });
    expect(q("ai-key-title")!.textContent).toBe("Change your AI key");
    expect(q("share-key-save")!.textContent).toBe("Save");
    expect(q("share-key-later")!.textContent).toBe("Cancel");
    q("share-key-later")!.click();
    expect(done).toHaveBeenCalledExactlyOnceWith(false);
  });

  it("a refused key: Dee's line, the field emptied, the step goes on", async () => {
    vi.mocked(shareSetupApi.saveKey).mockRejectedValue({ code: "share_ai_key_refused", message: "sk-or-v1-abc" });
    const { done } = await windowOn();
    typeKey("sk-or-v1-abc");
    q("share-key-save")!.click();
    await settle();
    expect(q("share-key-error")!.textContent).toBe("OpenRouter doesn't accept this key. Copy it again from OpenRouter, all of it.");
    expect((q("share-key-input") as HTMLInputElement).value).toBe("");
    expect(document.body.innerHTML).not.toContain("sk-or-v1-abc");
    expect(done).not.toHaveBeenCalled();
  });

  it("a key this computer couldn't keep: each form's line, and the pasted key stays for Try again", async () => {
    for (const [form, line] of [
      ["save", "Batonly couldn't save the key on this computer. Try again."],
      ["change", "Batonly couldn't save the new key on this computer, so your old key is still in use. Try again."],
      ["copy", "Batonly couldn't save the key on this computer, so no link was copied. Try again."],
    ] as const) {
      for (const c of mounted) void unmount(c);
      mounted = [];
      document.body.innerHTML = "";
      vi.mocked(shareSetupApi.saveKey).mockReset().mockRejectedValue({ code: "share_key_write_failed" });
      const { done } = await windowOn({ form });
      typeKey("sk-or-v1-abc");
      q("share-key-save")!.click();
      await settle();
      expect(q("share-key-error")!.textContent, form).toBe(line);
      expect((q("share-key-input") as HTMLInputElement).value, form).toBe("sk-or-v1-abc");
      expect(document.body.innerHTML, form).not.toContain("sk-or-v1-abc");
      expect(done, form).not.toHaveBeenCalled();
    }
  });

  it("an older service file holding a key: said once, then Continue ends the step saved", async () => {
    vi.mocked(shareSetupApi.saveKey).mockResolvedValue({ serviceHoldsKey: true });
    const { done } = await windowOn();
    typeKey("sk-or-v1-abc");
    q("share-key-save")!.click();
    await settle();
    expect(q("share-key-service")).not.toBeNull();
    expect(done).not.toHaveBeenCalled();
    q("share-key-continue")!.click();
    expect(done).toHaveBeenCalledExactlyOnceWith(true);
  });

  it("Rust's view unread: the Save form for Hermes, with no cost line rather than one with no figure", async () => {
    await windowOn({}, { view: async () => Promise.reject(new Error("no")) });
    expect(q("ai-key-title")!.textContent).toBe(W.TITLE.hermes);
    expect(q("ai-key-cost")).toBeNull();
    expect(document.body.textContent).not.toContain("US$");
  });
});
