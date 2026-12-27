// @vitest-environment happy-dom
//
// #1641 review: sharing was on and Batonly couldn't start it again after "Remove key" or "Change key", so the old key
// is still used for friends' cards. Dee's two sentences (15 Dec): under the Settings row until sharing is restarted or
// turned off, then gone with no press; in the key box only while it is open; Hermes, and OpenClaw from C16 part 3.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const calls = vi.hoisted(() => ({
  stateHandler: null as null | (() => void),
}));
vi.mock("../lib/api", async (importOriginal) => {
  const real = await importOriginal<typeof import("../lib/api")>();
  return {
    ...real,
    api: {
      ...real.api,
      sharingOpen: async () => {},
      aiKeyRemove: async () => ({ removed: true, restarted: false, restartCode: "service_not_installed" }),
      onSharingKeyStep: async () => () => {},
      onConnectorState: async (h: () => void) => {
        calls.stateHandler = h;
        return () => {};
      },
    },
  };
});
vi.mock("../lib/shareSetupApi", () => ({ shareSetupApi: { saveKey: vi.fn() } }));

import { KEPT_LINE, keptLine, savedKeptLine } from "../lib/aiKey";
import type { AiKeyStatus } from "../lib/api";
import { shareSetupApi } from "../lib/shareSetupApi";
import AiKeyBox from "./AiKeyBox.svelte";
import AiKeySetting from "./AiKeySetting.svelte";

const REMOVED =
  "Batonly couldn't restart sharing, so the key you removed is still used for your friends' cards. Turn sharing off to stop that.";
const CHANGED =
  "Batonly couldn't restart sharing, so your old key is still used for your friends' cards. Turn sharing off, then on again.";

let mounted: Record<string, unknown>[] = [];
beforeEach(() => {
  calls.stateHandler = null;
  vi.mocked(shareSetupApi.saveKey).mockReset();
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
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
  }
}
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);

describe("Dee's sentences", () => {
  it("are exact", () => {
    expect(KEPT_LINE).toEqual({ removed: REMOVED, changed: CHANGED });
  });

  it("are shown only while Rust says the old key is in use: Hermes, and OpenClaw since its copies use it", () => {
    for (const runtime of ["hermes", "openclaw"] as const) {
      expect(keptLine({ runtime, keptAfter: "removed" })).toBe(REMOVED);
      expect(keptLine({ runtime, keptAfter: "changed" })).toBe(CHANGED);
      expect(keptLine({ runtime, keptAfter: null })).toBe("");
      expect(keptLine({ runtime })).toBe("");
    }
    expect(keptLine({ runtime: null, keptAfter: "removed" })).toBe("");
    expect(keptLine(null)).toBe("");
  });

  it("the box's line is the Change sentence after a Change save that could not restart", () => {
    expect(savedKeptLine({ restarted: false }, "change")).toBe(CHANGED);
    expect(savedKeptLine({}, "change")).toBe("");
    // No key before ("Add a key", the setup's step): there is no old key in use.
    expect(savedKeptLine({ restarted: false }, "save")).toBe("");
  });
});

describe("the Settings row", () => {
  function row(answers: AiKeyStatus[]) {
    let i = 0;
    const load = async (): Promise<AiKeyStatus> => answers[Math.min(i++, answers.length - 1)]!;
    mounted.push(mount(AiKeySetting, { target: document.body, props: { load, anyoneHasAccess: async () => true } }));
  }

  it("shows the Remove sentence after Remove key, then takes it away when sharing is off, with no press", async () => {
    row([
      { saved: true, runtime: "hermes", keptAfter: null },
      { saved: false, runtime: "hermes", keptAfter: "removed" },
      { saved: false, runtime: "hermes", keptAfter: null },
    ]);
    await settle();
    expect(q("ai-key-kept")).toBeNull();
    q("ai-key-remove")!.click();
    await settle();
    q("ai-key-remove-yes")!.click();
    await settle();
    expect(q("ai-key-kept")?.textContent).toBe(REMOVED);
    expect(q("ai-key-setting-error")).toBeNull();
    // The connector's state changed (sharing turned off, or started again): the row reads again.
    calls.stateHandler!();
    await settle();
    expect(q("ai-key-kept")).toBeNull();
  });

  it("shows the Change sentence after a change, until sharing is restarted", async () => {
    row([
      { saved: true, runtime: "hermes", keptAfter: "changed" },
      { saved: true, runtime: "hermes", keptAfter: null },
    ]);
    await settle();
    expect(q("ai-key-kept")?.textContent).toBe(CHANGED);
    calls.stateHandler!();
    await settle();
    expect(q("ai-key-kept")).toBeNull();
  });

  it("shows the line for OpenClaw too, whose copies use the key (C16 part 3); none with no row", async () => {
    row([{ saved: false, runtime: "openclaw", keptAfter: "removed" }]);
    await settle();
    expect(q("ai-key-kept")?.textContent).toBe(REMOVED);
    for (const c of mounted) void unmount(c);
    mounted = [];
    row([{ saved: false, runtime: null, keptAfter: "removed" }]);
    await settle();
    expect(q("ai-key-kept")).toBeNull();
  });
});

describe("the key box", () => {
  function box(runtime: "hermes" | "openclaw", onDone: (saved: boolean) => void) {
    mounted.push(
      mount(AiKeyBox, {
        target: document.body,
        props: { form: "change", runtime, cardLimitUsd: "0.50", onDone, openPage: async () => {} },
      }),
    );
  }
  async function typeAndSave() {
    const input = q("share-key-input") as HTMLInputElement;
    input.value = "sk-or-v1-abc";
    input.dispatchEvent(new Event("input"));
    await settle();
    q("share-key-save")!.click();
    await settle();
  }

  it("shows the Change sentence while it stays open", async () => {
    vi.mocked(shareSetupApi.saveKey).mockResolvedValue({ serviceHoldsKey: true, restarted: false });
    const done = vi.fn();
    box("hermes", done);
    await settle();
    await typeAndSave();
    expect(done).not.toHaveBeenCalled();
    expect(q("ai-key-kept")?.textContent).toBe(CHANGED);
  });

  it("closes after the save when nothing keeps it open: the row says it then", async () => {
    vi.mocked(shareSetupApi.saveKey).mockResolvedValue({ serviceHoldsKey: false, restarted: false });
    const done = vi.fn();
    box("hermes", done);
    await settle();
    await typeAndSave();
    expect(done).toHaveBeenCalledExactlyOnceWith(true);
  });

  it("shows it for OpenClaw too (C16 part 3)", async () => {
    vi.mocked(shareSetupApi.saveKey).mockResolvedValue({ serviceHoldsKey: true, restarted: false });
    box("openclaw", vi.fn());
    await settle();
    await typeAndSave();
    expect(q("share-key-service")).not.toBeNull();
    expect(q("ai-key-kept")?.textContent).toBe(CHANGED);
  });
});
