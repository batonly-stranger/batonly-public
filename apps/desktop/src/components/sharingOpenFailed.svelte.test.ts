// @vitest-environment happy-dom
//
// #1842: a press that opens the `sharing` window and fails shows the failure (the words `failureFor` has) and offers
// "Try again", where it used to be dropped with `.catch(() => {})`. `window_failed` is what `sharing_open` answers.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  api: {
    sharingOpen: vi.fn(),
    sharingClose: vi.fn(),
    onSharingKeyStep: vi.fn(),
    connectorStatus: vi.fn(),
    onConnectorStatus: vi.fn(),
  },
}));

import { api } from "../lib/api";
import { failureFor } from "../lib/failure";
import FriendsNotice from "./FriendsNotice.svelte";
import ShareKeyStep from "./ShareKeyStep.svelte";

const mocked = vi.mocked(api);
let mounted: Record<string, unknown>[] = [];
const settle = async () => {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    await new Promise((r) => setTimeout(r, 0));
  }
  flushSync();
};
const one = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const windowFailed = { code: "window_failed", params: {} };

afterEach(() => {
  for (const m of mounted) unmount(m);
  mounted = [];
  document.body.innerHTML = "";
  vi.resetAllMocks();
});

describe("a failed open of the sharing window is shown", () => {
  it("the key step says it, with the words failureFor has, and Try again opens it again", async () => {
    mocked.onSharingKeyStep.mockResolvedValue(() => {});
    mocked.sharingOpen.mockRejectedValue(windowFailed);
    mounted.push(mount(ShareKeyStep, { target: document.body, props: { onSaved: () => {}, onLater: () => {} } }));
    await settle();
    expect(one("share-key-open-failed")).not.toBeNull();
    expect(one("share-key-open-failed-title")?.textContent).toBe(failureFor("window_failed").title);
    expect(mocked.sharingOpen).toHaveBeenCalledTimes(1);
    // "Try again" opens the same step again, and a pass takes the box away.
    mocked.sharingOpen.mockResolvedValue(undefined);
    one("share-key-open-failed-fix")!.click();
    await settle();
    expect(mocked.sharingOpen).toHaveBeenCalledTimes(2);
    expect(mocked.sharingOpen).toHaveBeenLastCalledWith("key");
    expect(one("share-key-open-failed")).toBeNull();
  });

  it("a key step whose open passes shows nothing", async () => {
    mocked.onSharingKeyStep.mockResolvedValue(() => {});
    mocked.sharingOpen.mockResolvedValue(undefined);
    mounted.push(mount(ShareKeyStep, { target: document.body, props: { onSaved: () => {}, onLater: () => {} } }));
    await settle();
    expect(one("share-key-open-failed")).toBeNull();
  });

  it("the friends' notice that opens the key box says it when the window can't be made", async () => {
    mocked.connectorStatus.mockResolvedValue({
      warnings: [{ code: "friends_key_failed", params: { cause: "revoked", status: 402 } }],
    } as never);
    mocked.onConnectorStatus.mockResolvedValue(() => {});
    mocked.sharingOpen.mockRejectedValue(windowFailed);
    mounted.push(mount(FriendsNotice, { target: document.body }));
    await settle();
    const button = one("friends-notice-button");
    if (!button) throw new Error("no notice button");
    button.click();
    await settle();
    expect(mocked.sharingOpen).toHaveBeenCalledWith("ai_key_change");
    expect(one("friends-notice-open-failed")).not.toBeNull();
  });
});
