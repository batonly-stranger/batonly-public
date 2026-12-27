// @vitest-environment happy-dom
//
// C61 (Petra's Should line, 17 Dec): while sharing is paused (it runs, and the lockdown refuses the runtime: OpenClaw
// memory dreaming turned back on by hand), "Copy invite link" hands out no new link: nothing is made, nothing copied,
// sharing is not turned on again (no question), and the line under the button points to "See why", which opens
// Settings, Sharing ("Sharing is paused." with Dee's cause and step).

import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import OfferCopy from "./OfferCopy.svelte";
import type { InviteFacts } from "../lib/api";
import { PAUSED_NO_LINK, SEE_WHY } from "../lib/offer";

let mounted: Record<string, unknown>[] = [];
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

const settle = async () => {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
  }
};
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const text = (id: string) => q(id)?.textContent?.replace(/\s+/g, " ").trim() ?? "";

function facts(sharing: InviteFacts["sharing"]): InviteFacts {
  return { runtime: "openclaw", windows: false, keySaved: false, someoneHasAccess: false, holder: null, sharing };
}

describe("Copy invite link while sharing is paused", () => {
  it("hands out no link, turns nothing on and says See why", async () => {
    const make = vi.fn(async () => ({ link: "batonly://invite#secret" }));
    const write = vi.fn(async () => {});
    const turnOn = vi.fn(async () => ({ on: true }) as never);
    const seeWhy = vi.fn(async () => {});
    const onKeyBox = vi.fn();
    const onLent = vi.fn();
    mounted.push(
      mount(OfferCopy, {
        target: document.body,
        props: { onKeyBox, onLent, onNeedsTurnOn: vi.fn(), facts: async () => facts("paused"), make, write, turnOn, seeWhy },
      }),
    );
    q("offer-copy-invite")!.click();
    await settle();
    expect(make).not.toHaveBeenCalled();
    expect(write).not.toHaveBeenCalled();
    expect(turnOn).not.toHaveBeenCalled();
    expect(onKeyBox).not.toHaveBeenCalled();
    expect(onLent).not.toHaveBeenCalled();
    expect(PAUSED_NO_LINK).toBe("No link was copied, because sharing is paused.");
    expect(text("offer-copy-paused")).toBe(`${PAUSED_NO_LINK} ${SEE_WHY}`);
    q("offer-copy-see-why")!.click();
    await settle();
    expect(seeWhy).toHaveBeenCalledTimes(1);
  });

  it("copies again once sharing is on", async () => {
    let sharing: InviteFacts["sharing"] = "paused";
    const make = vi.fn(async () => ({ link: "batonly://invite#secret" }));
    const write = vi.fn(async () => {});
    mounted.push(
      mount(OfferCopy, {
        target: document.body,
        props: { onKeyBox: vi.fn(), onLent: vi.fn(), onNeedsTurnOn: vi.fn(), facts: async () => facts(sharing), make, write },
      }),
    );
    q("offer-copy-invite")!.click();
    await settle();
    expect(make).not.toHaveBeenCalled();
    sharing = "on";
    q("offer-copy-invite")!.click();
    await settle();
    expect(q("offer-copy-paused")).toBeNull();
    expect(write).toHaveBeenCalledWith("batonly://invite#secret");
  });
});
