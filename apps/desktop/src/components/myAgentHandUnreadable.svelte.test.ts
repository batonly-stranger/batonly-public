// @vitest-environment happy-dom
//
// C46 (#1447, Dee): the line at the top of "In your hand" while the approvals list cannot be read. Through the real
// component.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CANT_SHOW_WAITING, CHECK_AGAIN } from "../lib/handUnreadable";
import { IN_YOUR_HAND, NO_CARDS, ownerGroups, type ApprovalLike } from "../lib/ownerCards";
import MyAgentPage from "./MyAgentPage.svelte";

const NOW = Date.parse("2026-12-15T15:00:00");
let mounted: Record<string, unknown>[] = [];
afterEach(() => {
  for (const m of mounted) unmount(m);
  mounted = [];
  document.body.innerHTML = "";
});

function show(approvals: ApprovalLike[], more: Record<string, unknown> = {}) {
  const props = {
    groups: ownerGroups(approvals, null, NOW),
    hasPeople: true,
    onOpenCard: vi.fn(),
    onStop: vi.fn(() => Promise.resolve()),
    onOffers: vi.fn(),
    ...more,
  };
  mounted.push(mount(MyAgentPage, { target: document.body, props }));
  flushSync();
  return props;
}

const line = () => document.querySelector('[data-testid="hand-unreadable"]');
const headings = () => [...document.querySelectorAll("h2")].map((h) => h.textContent?.trim());
const checkButton = () => [...document.querySelectorAll("button")].find((b) => b.textContent?.trim() === CHECK_AGAIN);

describe("the unreadable-list line (C46, Dee)", () => {
  it("is not there while the list reads", () => {
    show([]);
    expect(line()).toBeNull();
    expect(document.body.textContent).toContain(NO_CARDS);
  });

  it("stands at the top of an otherwise empty In your hand, read once, with Check again beside it", () => {
    show([], { handUnreadable: true, onCheckAgain: vi.fn(() => Promise.resolve()) });
    expect(headings()).toEqual([IN_YOUR_HAND]);
    const status = line()?.querySelector('[role="status"]');
    expect(status?.textContent).toBe(CANT_SHOW_WAITING);
    // The button is beside the line, not read with it.
    expect(status?.querySelector("button")).toBeNull();
    expect(checkButton()).toBeDefined();
    // Nothing claims there are no cards, and no mark or code.
    expect(document.body.textContent).not.toContain(NO_CARDS);
    expect(document.body.textContent).not.toContain("(!)");
  });

  it("comes before the cards when some are shown", () => {
    show([{ task_id: "h1", text: "Hi", card_name: "Calm tone" }], { handUnreadable: true });
    const hand = document.querySelector('[data-testid="in-your-hand"]');
    expect(hand).not.toBeNull();
    expect(line()!.compareDocumentPosition(hand!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(headings()).toEqual([IN_YOUR_HAND]);
  });

  it("shows even before anyone has access, in place of the start page", () => {
    show([], { hasPeople: false, handUnreadable: true });
    expect(line()?.textContent).toContain(CANT_SHOW_WAITING);
  });

  it("Check again asks once at a time, and a check that fails adds nothing", async () => {
    let finish: () => void = () => {};
    const onCheckAgain = vi.fn(() => new Promise<void>((r) => (finish = r)));
    show([], { handUnreadable: true, onCheckAgain });
    checkButton()!.click();
    flushSync();
    checkButton()!.click();
    expect(onCheckAgain).toHaveBeenCalledTimes(1);
    finish();
    await Promise.resolve();
    await Promise.resolve();
    flushSync();
    // Still unreadable: the same one line, nothing more.
    expect(line()?.querySelector('[role="status"]')?.textContent).toBe(CANT_SHOW_WAITING);
    expect(line()?.querySelectorAll("p").length).toBe(1);
    expect(checkButton()!.disabled).toBe(false);
  });
});
