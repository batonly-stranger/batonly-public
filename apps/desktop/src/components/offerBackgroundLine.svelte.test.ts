// @vitest-environment happy-dom
//
// C44 part 3b: Sam's line about sharing in the background (15 Dec, #1445 comment, point 4), on the sharing screen. It
// stands in place of a question: none is asked. Setup as in offerScreen.svelte.test.ts.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { OfferSwitch, OfferView } from "../lib/api";
import { BACKGROUND_LINE } from "../lib/offer";
import OfferScreen from "./OfferScreen.svelte";

let mounted: Record<string, unknown>[] = [];
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});
async function settle() {
  for (let i = 0; i < 8; i++) {
    await Promise.resolve();
    flushSync();
  }
}
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const all = (id: string) => [...document.body.querySelectorAll<HTMLElement>(`[data-testid="${id}"]`)];
const text = (id: string) => (q(id)?.textContent ?? "").replace(/\s+/g, " ").trim();

function base(over: Partial<OfferView> = {}): OfferView {
  return {
    runtime: "hermes",
    skills: [
      { name: "recipes", line: "Plans a week of dinners", offer: "offerable", on: false, changed: false, waiting: false },
      { name: "build", line: null, offer: "needs_tools", on: false, changed: false, waiting: false },
      { name: "odd", line: null, offer: "refused", on: false, changed: false, waiting: false },
    ],
    somethingElse: true,
    askEachTask: false,
    name: "Sam",
    nameFrom: "computer",
    keySaved: false,
    toolProfileRemoved: false,
    subscriptions: [],
    ...over,
  };
}

/** A connector that applies each switch to `now`. */
function fake(start: OfferView = base()) {
  let now = structuredClone(start);
  const fakes = {
    now: () => now.name,
    read: vi.fn(async () => structuredClone(now)),
    change: vi.fn(async (c: OfferSwitch) => {
      if (c.what === "something_else") now.somethingElse = c.on;
      else if (c.what === "ask_each_task") now.askEachTask = c.on;
      else now.skills = now.skills.map((s) => (s.name === c.skill ? { ...s, on: c.on } : s));
      return structuredClone(now);
    }),
    saveName: vi.fn(async (n: string) => {
      // As offer_name_set answers, from the connector's rule (name_ok).
      if (/^[\s\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]*$/u.test(n)) throw { code: "name_empty" };
      if (/[\p{Cc}\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]/u.test(n)) throw { code: "name_refused" };
      now = { ...now, name: n, nameFrom: "chosen" };
      return { name: n, nameFrom: "chosen" as const };
    }),
  };
  return fakes;
}

async function open(f = fake()) {
  mounted.push(mount(OfferScreen, { target: document.body, props: f }));
  await settle();
  return f;
}

describe("the background line (Sam, C44 part 3b)", () => {
  it("is Sam's words", () => {
    expect(BACKGROUND_LINE).toBe(
      "Batonly keeps sharing while this window is closed and after you restart the computer. You can turn it off in Settings, under Sharing.",
    );
  });

  it.each(["hermes", "openclaw"] as const)("stands once at the end of the screen with %s", async (runtime) => {
    await open(fake(base({ runtime })));
    expect(all("offer-background")).toHaveLength(1);
    expect(text("offer-background")).toBe(BACKGROUND_LINE);
    const lines = all("offer-screen")[0]!.querySelectorAll("p");
    expect(lines[lines.length - 1]!.dataset.testid).toBe("offer-background");
  });

  it("is not shown while the screen cannot be read", async () => {
    const f = fake();
    f.read.mockRejectedValue({ code: "no_connector" });
    await open(f);
    expect(q("offer-background")).toBeNull();
  });
});
