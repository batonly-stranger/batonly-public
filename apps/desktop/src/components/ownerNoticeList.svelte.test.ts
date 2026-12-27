// @vitest-environment happy-dom
import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  connectorNotices: vi.fn(),
  connectorNoticeClose: vi.fn(),
  connectorPeerName: vi.fn(),
  connectorUnpair: vi.fn(),
  onConnectorNotices: vi.fn(),
}));
vi.mock("../lib/api", () => ({ api }));

import OwnerNoticeList from "./OwnerNoticeList.svelte";

let mounted: Record<string, unknown>[] = [];
let onChange: (() => void) | null = null;
beforeEach(() => {
  for (const f of Object.values(api)) f.mockReset();
  api.onConnectorNotices.mockImplementation((h: () => void) => {
    onChange = h;
    return Promise.resolve(() => {});
  });
  api.connectorNoticeClose.mockResolvedValue({ closed: true });
  api.connectorPeerName.mockResolvedValue({ peer: "dev1", name: "Maya" });
  api.connectorUnpair.mockResolvedValue({});
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  onChange = null;
  document.body.innerHTML = "";
});

const tick = () => new Promise((r) => setTimeout(r, 0));
async function show(notices: Record<string, unknown>[]) {
  api.connectorNotices.mockResolvedValue({ seq: 1, notices });
  mounted.push(mount(OwnerNoticeList, { target: document.body }));
  await tick();
  flushSync();
}
const shown = () => [...document.querySelectorAll('[data-testid="owner-notice"]')].map((n) => n.textContent ?? "");
const button = (label: string) => [...document.querySelectorAll("button")].find((b) => b.textContent?.trim() === label);

describe("the owner's notices in the main window (C49 part 3)", () => {
  it("shows each notice in Dee's words, and nothing when there is none", async () => {
    await show([]);
    expect(document.querySelector('[data-testid="owner-notices"]')).toBeNull();
    await show([{ notice: "n1", what: "joined", peer: "dev1", kind: "iphone" }]);
    expect(shown()[0]).toContain("An iPhone joined.");
    expect(button("Add name")).toBeDefined();
    expect(button("Remove")).toBeDefined();
    expect(button("Close")).toBeDefined();
  });

  it("closes a notice with one press, and reads again on the connector's event", async () => {
    await show([{ notice: "n1", what: "left", peer: "dev1", kind: "iphone" }]);
    button("Close")!.click();
    flushSync();
    expect(api.connectorNoticeClose).toHaveBeenCalledWith("n1");
    expect(shown()).toEqual([]);
    api.connectorNotices.mockResolvedValue({ seq: 2, notices: [{ notice: "n2", what: "left", peer: "dev2" }] });
    onChange!();
    await tick();
    flushSync();
    expect(shown()[0]).toContain("A friend left.");
  });

  it("Remove asks through the connector's own question", async () => {
    await show([{ notice: "n1", what: "link_used", peer: "dev1", kind: "windows" }]);
    expect(button("Add name")).toBeUndefined();
    button("Remove")!.click();
    expect(api.connectorUnpair).toHaveBeenCalledWith("dev1");
  });

  it("Add name: Dee's sentences, Cancel, and the name saved trimmed", async () => {
    await show([{ notice: "n1", what: "joined", peer: "dev1", kind: "iphone" }]);
    button("Add name")!.click();
    flushSync();
    const input = document.querySelector("input")!;
    expect(input.getAttribute("aria-label")).toBe("Name");
    expect(input.getAttribute("maxlength")).toBe("30");
    button("Save")!.click();
    await tick();
    flushSync();
    expect(document.querySelector('[role="alert"]')?.textContent).toBe("Type a name first.");
    expect(api.connectorPeerName).not.toHaveBeenCalled();
    input.value = "Ma​ya";
    input.dispatchEvent(new Event("input"));
    button("Save")!.click();
    await tick();
    flushSync();
    expect(document.querySelector('[role="alert"]')?.textContent).toBe(
      "This name has hidden characters. Type it again by hand.",
    );
    expect(api.connectorPeerName).not.toHaveBeenCalled();
    input.value = " Maya ";
    input.dispatchEvent(new Event("input"));
    button("Save")!.click();
    await tick();
    flushSync();
    expect(api.connectorPeerName).toHaveBeenCalledWith("dev1", "Maya");
    expect(document.querySelector("input")).toBeNull();
    button("Add name")!.click();
    flushSync();
    button("Cancel")!.click();
    flushSync();
    expect(document.querySelector("input")).toBeNull();
  });

  it("a paused notice's Check again opens the six-word box (part 4b)", async () => {
    const onCheck = vi.fn();
    api.connectorNotices.mockResolvedValue({
      seq: 1,
      notices: [
        { notice: "n1", what: "paused", said: "cut_off", peer: "dev1", kind: "iphone" },
        { notice: "n2", what: "paused", said: "changed", peer: "dev2" },
      ],
    });
    mounted.push(mount(OwnerNoticeList, { target: document.body, props: { onCheck } }));
    await tick();
    flushSync();
    expect(shown()[0]).toContain("An iPhone is paused. The six-word check was cut off.");
    expect([...document.querySelectorAll("button")].map((b) => b.textContent?.trim())).toEqual(["Check again", "Close", "Check with six words", "Close"]);
    button("Check again")!.click();
    expect(onCheck).toHaveBeenCalledWith("dev1", true);
    button("Check with six words")!.click();
    expect(onCheck).toHaveBeenCalledWith("dev2", false);
  });
});
