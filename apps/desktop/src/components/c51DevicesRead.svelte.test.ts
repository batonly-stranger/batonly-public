// @vitest-environment happy-dom
//
// #1452 (C51), Randy's second review of 1684: the devices list says "copy the details" for a read that failed, so it
// has the button too, not only for a removal.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/api", () => ({
  api: { setKeepRunning: vi.fn(), onBackgroundNote: vi.fn().mockResolvedValue(() => {}), onConnectorNotices: vi.fn().mockResolvedValue(() => {}), backgroundSettings: vi.fn().mockResolvedValue({}), keyLimits: vi.fn().mockResolvedValue(null), connectorPeers: vi.fn(), connectorGrants: vi.fn(), connectorUnpair: vi.fn(), connectorGrantRevoke: vi.fn(), onConnectorPeers: vi.fn(), onConnectorGrants: vi.fn() },
}));
vi.mock("../lib/shareFlowApi", () => ({
  shareFlowApi: { cancel: vi.fn(), grantChoices: vi.fn(), grant: vi.fn(), sharing: vi.fn() },
}));

import { api } from "../lib/api";
import { shareFlowApi } from "../lib/shareFlowApi";
import ShareDevices from "./ShareDevices.svelte";

const a = vi.mocked(api);
const flow = vi.mocked(shareFlowApi);
const clean = (s: string | null | undefined) => s?.replace(/\s+/g, " ").trim() ?? "";
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const settle = async () => {
  for (let i = 0; i < 8; i++) {
    await Promise.resolve();
    flushSync();
  }
};
let mounted: ReturnType<typeof mount>[] = [];
beforeEach(() => {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
  vi.clearAllMocks();
  a.connectorGrants.mockResolvedValue({ grants: [] });
  a.onConnectorPeers.mockResolvedValue(() => {});
  a.onConnectorGrants.mockResolvedValue(() => {});
  flow.sharing.mockResolvedValue("on");
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});
async function open() {
  mounted.push(mount(ShareDevices, { target: document.body, props: { onClose: vi.fn() } }));
  flushSync();
  await settle();
}

describe("the devices list: a read that failed for no named cause (C51)", () => {
  it("says to copy the details and offers the button, which copies the code", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    a.connectorPeers.mockRejectedValue({ code: "something_new" });
    await open();
    expect(clean(q("devices-error")?.textContent)).toBe(
      "Batonly couldn't finish that. Check again in a moment to see the current list. If it keeps happening, copy the details for whoever helps you.",
    );
    const b = q("devices-copy-details") as HTMLButtonElement;
    expect(b).not.toBeNull();
    b.click();
    await settle();
    expect(writeText).toHaveBeenCalledWith("Batonly stopped at: something_new");
  });

  it("a read that failed with a named cause says that and has no button", async () => {
    a.connectorPeers.mockRejectedValue({ code: "connector_not_running" });
    await open();
    expect(clean(q("devices-error")?.textContent)).toContain("isn't responding");
    expect(q("devices-copy-details")).toBeNull();
  });
});
