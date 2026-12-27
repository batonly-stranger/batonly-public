// @vitest-environment happy-dom
//
// C15: "Always check new people with six words". Off unless the owner turns it on; on is one press from any window
// (it narrows); off only in the `sharing` window (N10 § 2.3): in `main`, pressing it while on opens `sharing` at the
// switch and changes nothing.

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

import { NO_LINK_COPIED_SIX_WORDS_ON, SIX_WORDS_NOT_TURNED_OFF, SIX_WORDS_NOT_TURNED_ON, SIX_WORDS_SWITCH } from "../lib/sixWords";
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
const line = () => document.body.querySelector('[data-testid="six-words-error"]')?.textContent ?? null;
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

describe("the six-word switch in main's Settings (C15)", () => {
  it("is off by default, with Dee's label, and on is one press with no window", async () => {
    mounted.push(mount(SixWordsSwitch, { target: document.body }));
    await settle();
    expect(document.body.textContent).toContain(SIX_WORDS_SWITCH);
    expect(SIX_WORDS_SWITCH).toBe("Always check new people with six words");
    expect(box()!.checked).toBe(false);
    await press();
    expect(calls.ons).toBe(1);
    expect(box()!.checked).toBe(true);
    expect(calls.opened).toEqual([]);
  });

  it("does not turn it off here: it opens the sharing window at the switch", async () => {
    calls.on = true;
    mounted.push(mount(SixWordsSwitch, { target: document.body }));
    await settle();
    expect(box()!.checked).toBe(true);
    await press();
    expect(calls.opened).toEqual(["six_words"]);
    expect(calls.on).toBe(true);
    expect(box()!.checked).toBe(true);
    // Turned off there: main reads it again when it gets the focus back.
    calls.on = false;
    window.dispatchEvent(new Event("focus"));
    await settle();
    expect(box()!.checked).toBe(false);
  });

  it("is not shown while it cannot be read", async () => {
    calls.failRead = true;
    mounted.push(mount(SixWordsSwitch, { target: document.body }));
    await settle();
    expect(box()).toBeNull();
  });

  // Dee, 15 Dec: the line agrees with what the switch reads after the press, and goes at the next press.
  it("a turn-on that failed and still reads off says so in Dee's words, until the next press", async () => {
    calls.failSet = true;
    mounted.push(mount(SixWordsSwitch, { target: document.body }));
    await settle();
    await press();
    expect(box()!.checked).toBe(false);
    expect(line()).toBe("Batonly couldn't turn this on, so new people still get in without the six words. Try again.");
    expect(SIX_WORDS_NOT_TURNED_ON).toBe("Batonly couldn't turn this on, so new people still get in without the six words. Try again.");
    calls.failSet = false;
    await press();
    expect(line()).toBeNull();
    expect(box()!.checked).toBe(true);
  });

  it("a turn-on that failed but reads on (a file that can't be read) shows no line", async () => {
    calls.failSet = true;
    calls.afterFail = true;
    mounted.push(mount(SixWordsSwitch, { target: document.body }));
    await settle();
    await press();
    expect(box()!.checked).toBe(true);
    expect(line()).toBeNull();
  });

  it("the words for a link refused while it is on are Dee's", () => {
    expect(NO_LINK_COPIED_SIX_WORDS_ON).toBe('No link was copied, because "Always check new people with six words" is on.');
  });
});

// What `sharing_view` answers when `main` asked for the switch (C16 part 2 made it an object).
const sixWordsView = { view: "six_words", form: "save", runtime: "hermes", cardLimitUsd: "0.50" } as const;

describe("the six-word switch in the sharing window (C15)", () => {
  it("shows the switch when main asked for it, and turns it off with one press", async () => {
    calls.on = true;
    mounted.push(mount(SharingWindow, { target: document.body, props: { view: async () => sixWordsView } }));
    await settle();
    expect(document.body.querySelector('[data-testid="share-key-input"]')).toBeNull();
    expect(box()!.checked).toBe(true);
    await press();
    expect(calls.sets).toEqual([false]);
    expect(box()!.checked).toBe(false);
    await press();
    expect(calls.sets).toEqual([false, true]);
    expect(calls.opened).toEqual([]);
  });

  it("a turn-off that failed and still reads on says so in Dee's words", async () => {
    calls.on = true;
    calls.failSet = true;
    mounted.push(mount(SharingWindow, { target: document.body, props: { view: async () => sixWordsView } }));
    await settle();
    await press();
    expect(box()!.checked).toBe(true);
    expect(line()).toBe("Batonly couldn't turn this off, so new people are still checked with six words. Try again.");
    expect(SIX_WORDS_NOT_TURNED_OFF).toBe("Batonly couldn't turn this off, so new people are still checked with six words. Try again.");
  });

  it("shows the key box when the view cannot be read", async () => {
    mounted.push(
      mount(SharingWindow, {
        target: document.body,
        props: {
          view: async () => {
            throw new Error("no");
          },
        },
      }),
    );
    await settle();
    expect(box()).toBeNull();
    expect(document.body.querySelector('[data-testid="share-key-input"]')).not.toBeNull();
  });
});
