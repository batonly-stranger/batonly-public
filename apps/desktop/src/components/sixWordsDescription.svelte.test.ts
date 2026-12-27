// @vitest-environment happy-dom
//
// C44 part 3b: Dee's one description of "Always check new people with six words", always under the switch, on or off,
// in Settings and in the `sharing` window. There is no warning and no question on turning it on. Setup as in
// sixWords.svelte.test.ts.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const calls = vi.hoisted(() => ({
  on: false,
  opened: [] as string[],
  sets: [] as boolean[],
  ons: 0,
  failRead: false,
  failSet: false,
  // What the switch reads after a failed set (a file that can't be read counts as on).
  afterFail: null as boolean | null,
}));
vi.mock("../lib/api", async (importOriginal) => {
  const real = await importOriginal<typeof import("../lib/api")>();
  return {
    ...real,
    api: {
      ...real.api,
      sixWordsState: async () => {
        if (calls.failRead) throw { code: "no_connector" };
        return { on: calls.on };
      },
      sixWordsOn: async () => {
        calls.ons++;
        if (calls.failSet) {
          if (calls.afterFail !== null) calls.on = calls.afterFail;
          throw { code: "command_failed" };
        }
        calls.on = true;
        return { on: true };
      },
      sharingSixWords: async () => ({ on: calls.on }),
      sharingSixWordsSet: async (on: boolean) => {
        calls.sets.push(on);
        if (calls.failSet) {
          if (calls.afterFail !== null) calls.on = calls.afterFail;
          throw { code: "command_failed" };
        }
        calls.on = on;
        return { on };
      },
      sharingOpen: async (what: string) => {
        calls.opened.push(what);
      },
    },
  };
});

import { NO_LINK_COPIED_SIX_WORDS_ON, SIX_WORDS_DESCRIPTION } from "../lib/sixWords";
import SharingWindow from "./SharingWindow.svelte";
import SixWordsSwitch from "./SixWordsSwitch.svelte";

let mounted: Record<string, unknown>[] = [];
beforeEach(() => {
  calls.on = false;
  calls.opened = [];
  calls.sets = [];
  calls.ons = 0;
  calls.failRead = false;
  calls.failSet = false;
  calls.afterFail = null;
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
const box = () => document.body.querySelector<HTMLInputElement>('[data-testid="six-words-switch"]');
async function press() {
  const b = box()!;
  b.checked = !b.checked;
  b.dispatchEvent(new Event("change", { bubbles: true }));
  await settle();
}

const description = () => document.body.querySelectorAll<HTMLElement>('[data-testid="six-words-description"]');
const sixWordsView = { view: "six_words", form: "save", runtime: null, cardLimitUsd: "1.00" } as const;

describe("the six-word switch's description (Dee, C44 part 3b)", () => {
  it("is Dee's words", () => {
    expect(SIX_WORDS_DESCRIPTION).toBe(
      "With this on, invite links stop working. A new person can get in only with the Batonly app, by comparing six words with you.",
    );
    // The line for a refused copy stays as it was.
    expect(NO_LINK_COPIED_SIX_WORDS_ON).toBe('No link was copied, because "Always check new people with six words" is on.');
  });

  it.each([false, true])("stands under the switch in Settings while it is %s, as its one description", async (on) => {
    calls.on = on;
    mounted.push(mount(SixWordsSwitch, { target: document.body }));
    await settle();
    expect(description()).toHaveLength(1);
    expect(description()[0]!.textContent).toBe(SIX_WORDS_DESCRIPTION);
    expect(box()!.getAttribute("aria-describedby")).toBe(description()[0]!.id);
  });

  it("stays on a press that turns it on, with no question and no other line", async () => {
    mounted.push(mount(SixWordsSwitch, { target: document.body }));
    await settle();
    await press();
    expect(calls.ons).toBe(1);
    expect(box()!.checked).toBe(true);
    expect(description()).toHaveLength(1);
    expect(document.body.querySelector("dialog")).toBeNull();
    expect(document.body.querySelector('[role="alert"]')).toBeNull();
  });

  it("is under the switch in the sharing window too, each with its own id", async () => {
    calls.on = true;
    mounted.push(mount(SixWordsSwitch, { target: document.body }));
    mounted.push(mount(SharingWindow, { target: document.body, props: { view: async () => sixWordsView } }));
    await settle();
    const ds = [...description()];
    expect(ds).toHaveLength(2);
    for (const d of ds) expect(d.textContent).toBe(SIX_WORDS_DESCRIPTION);
    expect(ds[0]!.id).not.toBe(ds[1]!.id);
  });

  it("is not shown while the switch cannot be read", async () => {
    calls.failRead = true;
    mounted.push(mount(SixWordsSwitch, { target: document.body }));
    await settle();
    expect(description()).toHaveLength(0);
  });
});
