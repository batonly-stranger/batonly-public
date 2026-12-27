// @vitest-environment happy-dom
//
// Item 895 (Tess, finding 5): OpenClaw set up and its program found nowhere Batonly looks gets Dee's "Batonly can't find
// OpenClaw", with "Check again" and "Copy details"; not "OpenClaw isn't set up yet". No picker.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { OfferView } from "../lib/api";
import { CHECK_AGAIN } from "../lib/checkWords";
import { turnOnFailureCode, type Programs, type TurnedOn } from "../lib/shareStart";
import ShareStart from "./ShareStart.svelte";

let mounted: Record<string, unknown>[] = [];
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
});
async function settle() {
  for (let i = 0; i < 12; i++) {
    await Promise.resolve();
    flushSync();
  }
}
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const text = (id: string) => (q(id)?.textContent ?? "").replace(/\s+/g, " ").trim();

describe("Share your agent: Batonly can't find OpenClaw", () => {
  it("says Dee's words with Check again and Copy details", async () => {
    const turnOn = vi.fn(async (): Promise<TurnedOn> =>
      Promise.reject({ code: "share_nothing_ready", params: { runtime: "openclaw", why: "program_not_found" } }),
    );
    mounted.push(
      mount(ShareStart, {
        target: document.body,
        props: {
          onOn: vi.fn(),
          turnOn,
          programs: async (): Promise<Programs> => null,
          read: (): Promise<OfferView> => new Promise(() => {}),
          times: { everyMs: 10, forMs: 100 },
        },
      }),
    );
    await settle();
    q("share-start-turn-on")!.click();
    await settle();
    expect(text("share-start-failed-title")).toBe("Batonly can't find OpenClaw");
    expect(text("share-start-failed-cause")).toBe(
      "OpenClaw is set up on this computer, but Batonly can't find the program itself. It may be installed in a place Batonly doesn't look.",
    );
    expect(text("share-start-failed-fix")).toBe(CHECK_AGAIN);
    expect(q("share-start-failed-copy")).not.toBeNull();
  });

  it("is only for OpenClaw's missing program; other not-ready cases keep their words", () => {
    const e = (params: Record<string, string>) => ({ code: "share_nothing_ready", params });
    expect(turnOnFailureCode(e({ runtime: "openclaw", why: "program_not_found" }), "share_nothing_ready")).toBe(
      "share_nothing_ready.openclaw_not_found",
    );
    expect(turnOnFailureCode(e({ runtime: "openclaw" }), "share_nothing_ready")).toBe("share_nothing_ready.openclaw");
    expect(turnOnFailureCode(e({ runtime: "hermes", why: "program_not_found" }), "share_nothing_ready")).toBe(
      "share_nothing_ready.hermes",
    );
  });
});
