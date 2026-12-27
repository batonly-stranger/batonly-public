// @vitest-environment happy-dom
//
// C16 part 4 (#1417): the owner's notices about friends' cards in the main window, through the real component: read
// from the connector's status, replaced by each `connector-status-updated`, and each button does its one thing.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  api: {
    connectorStatus: vi.fn(),
    onConnectorStatus: vi.fn(),
    friendsCheckAgain: vi.fn(),
    friendsOpenPage: vi.fn(),
    sharingOpen: vi.fn(),
  },
}));

import { api } from "../lib/api";
import FriendsNotice from "./FriendsNotice.svelte";

const mocked = vi.mocked(api);
let mounted: Record<string, unknown>[] = [];
let push: ((s: unknown) => void) | null = null;
const settle = async () => {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
  }
  flushSync();
};
const all = (id: string) => [...document.body.querySelectorAll<HTMLElement>(`[data-testid="${id}"]`)];
const button = () => {
  const b = all("friends-notice-button")[0];
  if (!b) throw new Error("no notice button");
  return b;
};
const keyFailed = (cause: string) => ({ code: "friends_key_failed", params: { cause, status: 402 } });
const routeUnset = { code: "friends_route_unset", params: {} };

async function open(status: unknown) {
  mocked.connectorStatus.mockResolvedValue(status as never);
  mocked.onConnectorStatus.mockImplementation(async (h) => {
    push = h;
    return () => (push = null);
  });
  mounted.push(mount(FriendsNotice, { target: document.body }));
  await settle();
}

beforeEach(() => {
  vi.clearAllMocks();
  push = null;
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

describe("the owner's notices about friends' cards (C16 part 4)", () => {
  it("shows nothing while the connector reports neither", async () => {
    await open({ warnings: [] });
    expect(all("friends-notice")).toHaveLength(0);
  });

  it("shows what the status reports, and goes when a new status no longer does", async () => {
    await open({ warnings: [routeUnset, keyFailed("no_credit")] });
    expect(all("friends-notice-line").map((e) => e.textContent)).toEqual([
      "Batonly couldn't check what AI models cost, so friends' cards come back not done until it can.",
      "You have no OpenRouter credit. Friends' cards come back not done until you add some.",
    ]);
    push?.({ warnings: [] });
    flushSync();
    expect(all("friends-notice")).toHaveLength(0);
  });

  it("a page button opens its page by name; \"Add a new key\" opens the key box's Change form", async () => {
    await open({ warnings: [keyFailed("no_credit")] });
    button().click();
    await settle();
    expect(mocked.friendsOpenPage).toHaveBeenCalledWith("credits");
    push?.({ warnings: [keyFailed("revoked")] });
    flushSync();
    expect(button().textContent).toBe("Add a new key");
    button().click();
    await settle();
    expect(mocked.sharingOpen).toHaveBeenCalledWith("ai_key_change");
  });

  it("\"Check again\" asks the connector, then reads the status again; a refusal leaves the notice", async () => {
    await open({ warnings: [routeUnset] });
    mocked.friendsCheckAgain.mockResolvedValue({ route_set: true });
    mocked.connectorStatus.mockResolvedValue({ warnings: [] } as never);
    button().click();
    await settle();
    expect(mocked.friendsCheckAgain).toHaveBeenCalledTimes(1);
    expect(all("friends-notice")).toHaveLength(0);

    push?.({ warnings: [routeUnset] });
    flushSync();
    mocked.friendsCheckAgain.mockRejectedValue({ code: "friends_check_too_soon", params: { retry_after_s: 20 } });
    button().click();
    await settle();
    expect(all("friends-notice")).toHaveLength(1);
  });

  it("\"Check again\" is held while a check runs, so one press asks once", async () => {
    await open({ warnings: [routeUnset] });
    let finish: (v: { route_set: boolean }) => void = () => {};
    mocked.friendsCheckAgain.mockReturnValue(new Promise((r) => (finish = r)));
    button().click();
    await settle();
    expect((button() as HTMLButtonElement).disabled).toBe(true);
    button().click();
    await settle();
    expect(mocked.friendsCheckAgain).toHaveBeenCalledTimes(1);
    finish({ route_set: false });
    await settle();
    expect((button() as HTMLButtonElement).disabled).toBe(false);
  });
});
