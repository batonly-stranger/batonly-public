// @vitest-environment happy-dom
// C49 part 4c (#1450, Dee, 15 Dec): the owner's window for a paused friend who joined in a browser: the notice and the
// person's page say Dee's line, and "Remove" is the only way on; no "Check again" or "Check with six words".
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
import PersonPage from "./PersonPage.svelte";

const MAYA =
  "Maya is paused. A six-word check isn't possible in a browser yet, so Maya needs a new link from you. Remove Maya, then copy a new link.";
const PAUSED = { notice: "n1", what: "paused", said: "changed", peer: "dev1", name: "Maya", at: "2026-12-15T10:00:00Z" };

let mounted: Record<string, unknown>[] = [];
beforeEach(() => {
  for (const f of Object.values(api)) f.mockReset();
  api.onConnectorNotices.mockImplementation(() => Promise.resolve(() => {}));
  api.connectorNotices.mockResolvedValue({ seq: 1, notices: [PAUSED] });
  api.connectorNoticeClose.mockResolvedValue({ closed: true });
  api.connectorUnpair.mockResolvedValue({});
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

const settle = async () => {
  for (let i = 0; i < 4; i++) await new Promise((r) => setTimeout(r, 0));
  flushSync();
};
const labels = () => [...document.querySelectorAll("button")].map((b) => b.textContent?.trim());
const button = (label: string) => [...document.querySelectorAll("button")].find((b) => b.textContent?.trim() === label);

describe("a paused browser friend in the owner's window", () => {
  it("the notice says Dee's line with Remove, and follows the people list", async () => {
    const props = $state({ browser: ["dev1"] as string[], onCheck: vi.fn() });
    mounted.push(mount(OwnerNoticeList, { target: document.body, props }));
    await settle();
    expect(document.querySelector('[data-testid="owner-notice"]')?.textContent).toContain(MAYA);
    expect(labels()).toEqual(["Remove", "Close"]);
    button("Remove")!.click();
    await settle();
    expect(api.connectorUnpair).toHaveBeenCalledWith("dev1");
    expect(props.onCheck).not.toHaveBeenCalled();

    // Not (or no longer) known as a browser friend: the app friend's words and its check.
    props.browser = [];
    flushSync();
    expect(document.body.textContent).not.toContain("browser");
    expect(labels()).toEqual(["Check with six words", "Close"]);
  });

  it("the person's page shows the line with no check button, and Remove", async () => {
    const row = { peer: "dev1", typed_name: "Maya", paired_at: "2026-12-13T10:00:00Z", joined_by_link: true, paused: { said: "changed", at: "2026-12-15T10:00:00Z" } };
    mounted.push(mount(PersonPage, { target: document.body, props: { row, onCheck: () => {} } }));
    flushSync();
    expect(document.body.textContent).toContain(MAYA);
    expect(document.querySelector('[data-testid="person-check-action"]')).toBeNull();
    expect(document.querySelector('[data-testid="person-remove"]')).not.toBeNull();
    expect(document.body.textContent).not.toContain("Check again");
  });

  it("before the people list is read, no notice offers a six-word check", async () => {
    const props = $state({ browser: null as string[] | null, onCheck: vi.fn() });
    mounted.push(mount(OwnerNoticeList, { target: document.body, props }));
    await settle();
    expect(labels()).toEqual(["Close"]);
    props.browser = [];
    flushSync();
    expect(labels()).toEqual(["Check with six words", "Close"]);
  });

  it("a close that fails brings the notice back, even when the next read fails too", async () => {
    mounted.push(mount(OwnerNoticeList, { target: document.body, props: { browser: ["dev1"] } }));
    await settle();
    api.connectorNoticeClose.mockRejectedValue(new Error("not reachable"));
    api.connectorNotices.mockRejectedValue(new Error("not reachable"));
    button("Close")!.click();
    flushSync();
    expect(document.querySelector('[data-testid="owner-notice"]')).toBeNull();
    await settle();
    expect(document.querySelector('[data-testid="owner-notice"]')?.textContent).toContain(MAYA);
  });
});
