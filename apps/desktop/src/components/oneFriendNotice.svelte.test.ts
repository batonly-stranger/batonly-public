// @vitest-environment happy-dom
// C17 (#1418): "Add an AI key" on the owner's notice opens the key box in its "Save" form, with nothing to copy.
import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  connectorNotices: vi.fn(),
  connectorNoticeClose: vi.fn(),
  connectorPeerName: vi.fn(),
  connectorUnpair: vi.fn(),
  onConnectorNotices: vi.fn(),
  sharingOpen: vi.fn(),
  connectorNoticeCheckAgain: vi.fn(),
}));
vi.mock("../lib/api", () => ({ api }));

import OwnerNoticeList from "./OwnerNoticeList.svelte";

let mounted: Record<string, unknown>[] = [];
beforeEach(() => {
  for (const f of Object.values(api)) f.mockReset();
  api.onConnectorNotices.mockResolvedValue(() => {});
  api.sharingOpen.mockResolvedValue(undefined);
  api.connectorNoticeCheckAgain.mockResolvedValue({ checked: true });
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

const tick = () => new Promise((r) => setTimeout(r, 0));
async function show(notices: Record<string, unknown>[]) {
  api.connectorNotices.mockResolvedValue({ seq: 1, notices });
  mounted.push(mount(OwnerNoticeList, { target: document.body }));
  await tick();
  flushSync();
}
const button = (label: string) => [...document.querySelectorAll("button")].find((b) => b.textContent?.trim() === label);

describe("the lent notice's one action (C17)", () => {
  it("opens the key box's Save form, and names no device", async () => {
    await show([{ notice: "wait.r1.1", what: "lent", because: "key", kind: "iphone" }]);
    expect(document.body.textContent).toContain(
      "An iPhone couldn't join. Your agent serves one friend at a time. Add an AI key to let a second friend in.",
    );
    expect(button("Remove")).toBeUndefined();
    expect(button("Add name")).toBeUndefined();
    button("Add an AI key")!.click();
    await tick();
    expect(api.sharingOpen).toHaveBeenCalledWith("ai_key_add");
    expect(api.connectorUnpair).not.toHaveBeenCalled();
  });

  it("after a key, no action but Close", async () => {
    await show([{ notice: "wait.r1.1", what: "lent", because: "key", kind: "iphone", lifted: "can_join" }]);
    expect(document.body.textContent).toContain("A second friend can join now. Ask them to open the link again.");
    expect(button("Add an AI key")).toBeUndefined();
    expect(button("Close")).toBeDefined();
  });

  it("a window that could not open leaves the notice as it was", async () => {
    api.sharingOpen.mockRejectedValue({ code: "internal" });
    await show([{ notice: "wait.r1.1", what: "lent", because: "key", kind: "iphone" }]);
    button("Add an AI key")!.click();
    await tick();
    flushSync();
    expect(button("Add an AI key")).toBeDefined();
  });

  it("Check again on the space notice tries at once, and the notice stays until the person gets in", async () => {
    await show([{ notice: "wait.r1.2", what: "disk_low", kind: "iphone", need_mb: 1948, os: "mac" }]);
    expect(document.body.textContent).toContain("An iPhone is waiting to get in, because this Mac is short of free space.");
    button("Check again")!.click();
    await tick();
    expect(api.connectorNoticeCheckAgain).toHaveBeenCalledWith("wait.r1.2");
    flushSync();
    expect(button("Check again")).toBeDefined();
  });
});
