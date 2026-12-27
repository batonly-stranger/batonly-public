// @vitest-environment happy-dom
//
// C105 (#1851, Dee's condition): "Show these settings" lands on the main window's "Is everything ready?" with the
// "Remove them…" (or "Remove it…") button in view, scrolled to when the list is long; the button and what it asks are
// unchanged. Opened any other way, the view is not moved.
import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { CheckLine } from "../lib/shareSetup";
import ShareSetupCheck from "./ShareSetupCheck.svelte";

let mounted: Record<string, unknown>[] = [];
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
  vi.restoreAllMocks();
});
async function settle() {
  for (let i = 0; i < 8; i++) {
    await Promise.resolve();
    flushSync();
  }
}
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);

const refused = (removable: string): CheckLine => ({ code: "openclaw_settings_refused", status: "fail", params: { removable, plugins: "codex", others: "1" } });
// A long list: many passing lines above the failing one.
const long = (removable: string): CheckLine[] => [
  ...Array.from({ length: 30 }, (_, i): CheckLine => ({ code: `line_${i}`, status: "pass", params: {} })),
  refused(removable),
];

function open(lines: CheckLine[], revealRemove: boolean) {
  const scrolled: Element[] = [];
  if (!("scrollIntoView" in HTMLElement.prototype)) {
    Object.defineProperty(HTMLElement.prototype, "scrollIntoView", { configurable: true, writable: true, value: () => {} });
  }
  vi.spyOn(HTMLElement.prototype, "scrollIntoView").mockImplementation(function (this: HTMLElement) {
    scrolled.push(this);
  });
  mounted.push(mount(ShareSetupCheck, { target: document.body, props: { lines, busy: false, onRecheck: vi.fn(), revealRemove } }));
  return scrolled;
}

describe("Show these settings lands with the remove button in view", () => {
  it.each([
    ["plugins.entries.codex,tools.profile", "Remove them…"],
    ["tools.profile", "Remove it…"],
  ])("scrolls %s's button into view, once", async (removable, label) => {
    const scrolled = open(long(removable), true);
    await settle();
    const b = q("share-fix-remove")!;
    expect(b.textContent?.trim()).toBe(label);
    expect(scrolled).toEqual([b]);
    await settle();
    expect(scrolled).toHaveLength(1);
  });

  it("opened another way, does not move the view", async () => {
    const scrolled = open(long("plugins.entries.codex,tools.profile"), false);
    await settle();
    expect(q("share-fix-remove")).not.toBeNull();
    expect(scrolled).toEqual([]);
  });
});
