// @vitest-environment happy-dom
//
// #1452 (C51): what "Check again" says when the connector refuses it, in Dee's words (15 Dec): too soon says so under
// the button and goes by itself; a check already running reads "Checking…"; a connector that serves no friends' cards
// takes the notice away and says nothing.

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
const settle = async () => {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
  }
  flushSync();
};
const all = (id: string) => [...document.body.querySelectorAll<HTMLElement>(`[data-testid="${id}"]`)];
const button = () => all("friends-notice-button")[0] as HTMLButtonElement;
const routeUnset = { code: "friends_route_unset", params: {} };

async function open() {
  mocked.connectorStatus.mockResolvedValue({ warnings: [routeUnset] } as never);
  mocked.onConnectorStatus.mockImplementation(async () => () => {});
  mounted.push(mount(FriendsNotice, { target: document.body }));
  await settle();
}

beforeEach(() => {
  vi.clearAllMocks();
});
afterEach(() => {
  vi.useRealTimers();
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

describe("a refused \"Check again\" (C51)", () => {
  it("too soon: Dee's line under the button, no count, and it goes by itself", async () => {
    await open();
    mocked.friendsCheckAgain.mockRejectedValue({ code: "friends_check_too_soon", params: { retry_after_s: 20 } });
    vi.useFakeTimers();
    button().click();
    await vi.advanceTimersByTimeAsync(0);
    flushSync();
    const line = all("friends-notice-too-soon");
    expect(line).toHaveLength(1);
    expect(line[0]!.textContent).toBe("Batonly checked a moment ago. Try again in half a minute.");
    expect(line[0]!.textContent).not.toMatch(/\d/);
    expect(all("friends-notice")).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(20_000);
    flushSync();
    expect(all("friends-notice-too-soon")).toHaveLength(0);
  });

  it("too soon with no wait given goes after half a minute", async () => {
    await open();
    mocked.friendsCheckAgain.mockRejectedValue({ code: "friends_check_too_soon", params: {} });
    vi.useFakeTimers();
    button().click();
    await vi.advanceTimersByTimeAsync(0);
    flushSync();
    expect(all("friends-notice-too-soon")).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(29_000);
    flushSync();
    expect(all("friends-notice-too-soon")).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1_500);
    flushSync();
    expect(all("friends-notice-too-soon")).toHaveLength(0);
  });

  it("a check already running: the button reads \"Checking…\", can't be pressed, and nothing else is said", async () => {
    await open();
    mocked.friendsCheckAgain.mockRejectedValue({ code: "friends_check_busy", params: {} });
    vi.useFakeTimers();
    button().click();
    await vi.advanceTimersByTimeAsync(0);
    flushSync();
    expect(button().textContent).toBe("Checking…");
    expect(button().disabled).toBe(true);
    expect(all("friends-notice-too-soon")).toHaveLength(0);
    expect(document.body.textContent).not.toMatch(/busy|running/i);
    await vi.advanceTimersByTimeAsync(3_500);
    flushSync();
    expect(button().textContent).toBe("Check again");
    expect(button().disabled).toBe(false);
  });

  it("no friends' cards on the owner's key: the notice is taken away and nothing is said", async () => {
    await open();
    mocked.friendsCheckAgain.mockRejectedValue({ code: "friends_not_served", params: {} });
    mocked.connectorStatus.mockResolvedValue({ warnings: [] } as never);
    button().click();
    await settle();
    expect(all("friends-notice")).toHaveLength(0);
    expect(document.body.textContent?.trim()).toBe("");
  });

  it("the button reads \"Checking…\" while a check of ours runs", async () => {
    await open();
    let finish: (v: { route_set: boolean }) => void = () => {};
    mocked.friendsCheckAgain.mockReturnValue(new Promise((r) => (finish = r)));
    button().click();
    await settle();
    expect(button().textContent).toBe("Checking…");
    finish({ route_set: false });
    await settle();
    expect(button().textContent).toBe("Check again");
  });
});
