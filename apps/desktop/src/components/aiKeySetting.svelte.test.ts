// @vitest-environment happy-dom
//
// C16 part 2: Settings, Sharing, "AI key for friends' cards" (Dee's words). The key is never shown; adding or changing
// it opens the key box in the `sharing` window; removing it asks once, here.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const calls = vi.hoisted(() => ({
  opened: [] as string[],
  removed: 0,
  removeFails: false,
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
      aiKeyRemove: async () => {
        calls.removed++;
        if (calls.removeFails) throw { code: "share_ai_key_remove_failed" };
        return { removed: true };
      },
      onSharingKeyStep: async (h: (saved: boolean) => void) => {
        calls.handler = h;
        return () => {};
      },
    },
  };
});

import type { AiKeyStatus } from "../lib/api";
import AiKeySetting from "./AiKeySetting.svelte";

let mounted: Record<string, unknown>[] = [];
beforeEach(() => {
  calls.opened = [];
  calls.removed = 0;
  calls.removeFails = false;
  calls.handler = null;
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
async function press(id: string) {
  q(id)!.click();
  flushSync();
  await settle();
}

async function row(states: AiKeyStatus[], anyone = true) {
  let i = 0;
  const load = vi.fn(async (): Promise<AiKeyStatus> => states[Math.min(i++, states.length - 1)]!);
  mounted.push(mount(AiKeySetting, { target: document.body, props: { load, anyoneHasAccess: async () => anyone } }));
  await settle();
  return load;
}

describe("Settings' AI key row (C16 part 2)", () => {
  it("with no key: 'No key saved.' and 'Add a key', which opens the box's Save form", async () => {
    await row([{ saved: false, runtime: "hermes" }]);
    expect(q("ai-key-setting")!.textContent).toContain("AI key for friends' cards");
    expect(q("ai-key-setting-state")!.textContent).toBe("No key saved.");
    expect(q("ai-key-add")!.textContent).toBe("Add a key");
    await press("ai-key-add");
    expect(calls.opened).toEqual(["ai_key_add"]);
  });

  it("with a key: the line, 'Change key' (the box's Change form) and 'Remove key'; the row reads again when the box ends", async () => {
    const load = await row([{ saved: true, runtime: "hermes" }]);
    expect(q("ai-key-setting-state")!.textContent).toBe("A key from OpenRouter is saved.");
    expect(q("ai-key-change")!.textContent).toBe("Change key");
    expect(q("ai-key-remove")!.textContent).toBe("Remove key");
    await press("ai-key-change");
    expect(calls.opened).toEqual(["ai_key_change"]);
    calls.handler!(true);
    await settle();
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("'Remove key' asks once, with the friends' sentence when someone has access, and after it the row has no key", async () => {
    await row([
      { saved: true, runtime: "hermes" },
      { saved: false, runtime: "hermes" },
    ]);
    await press("ai-key-remove");
    expect(calls.removed).toBe(0);
    expect(q("ai-key-remove-ask")!.textContent).toContain("Remove your AI key?");
    expect(q("ai-key-remove-text")!.textContent).toBe(
      "Your friends can't use your agent until you add a key again. The key stays valid on OpenRouter until you delete it there.",
    );
    expect(q("ai-key-remove-cancel")!.textContent).toBe("Cancel");
    await press("ai-key-remove-yes");
    expect(calls.removed).toBe(1);
    expect(q("ai-key-remove-ask")).toBeNull();
    expect(q("ai-key-setting-state")!.textContent).toBe("No key saved.");
    expect(q("ai-key-add")).not.toBeNull();
    // No screen and no notice after it.
    expect(q("ai-key-setting-error")).toBeNull();
  });

  it("nobody has access: only the key's sentence; Cancel removes nothing", async () => {
    await row([{ saved: true, runtime: "hermes" }], false);
    await press("ai-key-remove");
    expect(q("ai-key-remove-text")!.textContent).toBe("The key stays valid on OpenRouter until you delete it there.");
    expect(document.activeElement).toBe(q("ai-key-remove-yes"));
    await press("ai-key-remove-cancel");
    expect(calls.removed).toBe(0);
    expect(q("ai-key-change")).not.toBeNull();
    expect(document.activeElement).toBe(q("ai-key-remove"));
  });

  it("a removal that failed says Dee's line and the key stays", async () => {
    calls.removeFails = true;
    await row([{ saved: true, runtime: "hermes" }]);
    await press("ai-key-remove");
    await press("ai-key-remove-yes");
    expect(q("ai-key-setting-error")!.textContent).toBe(
      "Batonly couldn't remove the key from this computer. Try again.",
    );
    expect(q("ai-key-setting-state")!.textContent).toBe("A key from OpenRouter is saved.");
  });

  it("OpenClaw has the row (C16 part 3); no sharing set up (or OpenClaw on Windows, which Rust answers null): none", async () => {
    await row([{ saved: true, runtime: "openclaw" }]);
    expect(q("ai-key-setting-state")?.textContent).toBe("A key from OpenRouter is saved.");
    for (const c of mounted) void unmount(c);
    mounted = [];
    await row([{ saved: false, runtime: null }]);
    expect(q("ai-key-setting")).toBeNull();
  });
});
