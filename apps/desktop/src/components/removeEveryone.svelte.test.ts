// @vitest-environment happy-dom
//
// C52 (#1453): "Remove everyone's access" under Settings, Sharing. Dee's words; one question in the window, then one
// call of `sharing.remove_all`; what happened is said after: nobody, part of them, or nothing.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it } from "vitest";
import RemoveEveryone from "./RemoveEveryone.svelte";
import * as W from "../lib/removeEveryone";

let mounted: Record<string, unknown>[] = [];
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

function show(remove: () => Promise<{ removed: number; remaining: string[] }>) {
  const calls = { n: 0 };
  mounted.push(
    mount(RemoveEveryone, {
      target: document.body,
      props: {
        remove: () => {
          calls.n++;
          return remove();
        },
      },
    }),
  );
  flushSync();
  return calls;
}

describe("Remove everyone's access", () => {
  it("has Dee's line and button, and asks before anything is removed", async () => {
    const calls = show(async () => ({ removed: 2, remaining: [] }));
    expect(q("remove-everyone-line")?.textContent).toBe("Ends every friend's access and every invite link not opened yet.");
    expect(q("remove-everyone-open")?.textContent).toBe("Remove everyone's access");
    q("remove-everyone-open")?.click();
    await settle();
    expect(calls.n).toBe(0);
    expect(q("remove-everyone-ask")?.textContent).toContain("Remove everyone's access?");
    expect(q("remove-everyone-text")?.textContent).toBe(
      "Every friend loses access now, and every invite link not opened yet stops working. Cards that are with your agent stop. To let someone back in, you send them a new link.",
    );
    expect(q("remove-everyone-yes")?.textContent).toBe("Remove everyone");
    expect(document.activeElement).toBe(q("remove-everyone-yes"));
    expect(q("remove-everyone-cancel")?.textContent).toBe("Cancel");
  });

  it("Cancel removes nobody and gives the focus back to the button", async () => {
    const calls = show(async () => ({ removed: 1, remaining: [] }));
    q("remove-everyone-open")?.click();
    await settle();
    q("remove-everyone-cancel")?.click();
    await settle();
    expect(calls.n).toBe(0);
    expect(q("remove-everyone-ask")).toBeNull();
    expect(document.activeElement).toBe(q("remove-everyone-open"));
    expect(q("remove-everyone-said")).toBeNull();
  });

  it("says Removing… while it works, then that nobody has access", async () => {
    let finish: (v: { removed: number; remaining: string[] }) => void = () => {};
    const calls = show(() => new Promise((r) => (finish = r)));
    q("remove-everyone-open")?.click();
    await settle();
    q("remove-everyone-yes")?.click();
    await settle();
    expect(q("remove-everyone-yes")?.textContent).toBe("Removing…");
    expect((q("remove-everyone-yes") as HTMLButtonElement).disabled).toBe(true);
    expect((q("remove-everyone-cancel") as HTMLButtonElement).disabled).toBe(true);
    // A second press while it works does nothing.
    q("remove-everyone-yes")?.click();
    finish({ removed: 3, remaining: [] });
    await settle();
    expect(calls.n).toBe(1);
    expect(q("remove-everyone-said")?.textContent).toBe("Nobody has access now. To let someone in, copy a new invite link.");
    expect(q("remove-everyone-said")?.getAttribute("role")).toBe("status");
  });

  it.each([
    ["nothing removed", async () => ({ removed: 0, remaining: ["a"] }), W.FAILED],
    ["a failed call", async () => Promise.reject({ code: "connector_not_running" }), W.FAILED],
    ["part of them", async () => ({ removed: 1, remaining: ["a"] }), W.PARTLY],
  ])("%s: says so as an alert", async (_name, remove, line) => {
    show(remove as () => Promise<{ removed: number; remaining: string[] }>);
    q("remove-everyone-open")?.click();
    await settle();
    q("remove-everyone-yes")?.click();
    await settle();
    expect(q("remove-everyone-said")?.textContent).toBe(line);
    expect(q("remove-everyone-said")?.getAttribute("role")).toBe("alert");
  });

  it("uses Dee's sentences", () => {
    expect(W.FAILED).toBe("Batonly couldn't remove anyone's access. Try again.");
    expect(W.PARTLY).toBe("Not everyone was removed. Try again.");
    expect(W.saidAfter({ removed: 0, remaining: [] })).toBe(W.DONE);
  });
});
