// @vitest-environment happy-dom
//
// Item 895 (Tess, finding 5): a first "Turn sharing on" that ends on `share_not_set_up` says Dee's words on "Share your
// agent", never "It can't tell why", with "Try again" and "Copy details". Other places keep their own sentence.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { OfferView } from "../lib/api";
import { failureFor } from "../lib/failure";
import { setupErrorText } from "../lib/shareSetup";
import type { Programs, TurnedOn } from "../lib/shareStart";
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

describe("Share your agent: sharing couldn't be set up", () => {
  it("says Dee's words with Try again and Copy details, and Try again presses again", async () => {
    const turnOn = vi.fn(async (): Promise<TurnedOn> => Promise.reject({ code: "share_not_set_up" }));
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
    expect(text("share-start-failed-title")).toBe("Sharing couldn't be set up");
    expect(text("share-start-failed-cause")).toBe(
      "Batonly didn't finish setting sharing up on this computer. Nothing is shared. Try again.",
    );
    expect(text("share-start-failed-fix")).toBe("Try again");
    expect(q("share-start-failed-copy")).not.toBeNull();
    expect(document.body.textContent).not.toContain("can't tell why");
    q("share-start-failed-fix")!.click();
    await settle();
    expect(turnOn).toHaveBeenCalledTimes(2);
  });

  it("is said only on this screen: the setup screens keep their sentence", () => {
    expect(failureFor("share_not_set_up.turn_on").title).toBe("Sharing couldn't be set up");
    expect(setupErrorText({ code: "share_not_set_up" })).toBe("Sharing isn't set up on this computer yet. Go back and set it up first.");
  });
});
