// @vitest-environment happy-dom
//
// C100 (#1818): while a removal runs (after the owner's yes on the system question) the person's page says, in grey
// under the title, that it can take a minute or two (Dee, 17 Dec); the Remove button stays disabled; the line goes
// when the call ends.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({
  connectorUnpair: vi.fn(),
  connectorPeerName: vi.fn(),
  onUnpairStarted: vi.fn(),
}));
vi.mock("../lib/api", () => ({ api }));

import PersonPage from "./PersonPage.svelte";
import { removal, removalEnded, removingLine, ROW_REMOVING } from "../lib/removeWait.svelte";

let mounted: Record<string, unknown>[] = [];
let started: ((peer: string) => void) | null = null;
const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const settle = async () => {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
    flushSync();
  }
};

beforeEach(() => {
  vi.clearAllMocks();
  removalEnded("dev1");
  removalEnded("dev2");
  api.onUnpairStarted.mockImplementation((h: (peer: string) => void) => {
    started = h;
    return Promise.resolve(() => {});
  });
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  document.body.innerHTML = "";
});

const maya = { peer: "dev1", typed_name: "Maya", kind: "iphone", paired_at: "2026-12-13T10:00:00Z" };
const nameless = { peer: "dev2", kind: "iphone", paired_at: "2026-12-13T10:00:00Z" };

async function open(row: { peer: string } & Record<string, unknown>) {
  mounted.push(mount(PersonPage, { target: document.body, props: { row, onCheck: () => {} } }));
  await settle();
}

describe("Dee's removal words (17 Dec)", () => {
  it("are these", () => {
    expect(removingLine("Maya")).toBe("Removing Maya and erasing Maya's cards. This can take a minute or two.");
    expect(removingLine(null)).toBe("Removing this friend and erasing their cards. This can take a minute or two.");
    expect(ROW_REMOVING).toBe("Removing…");
  });
});

describe("the person's page while a removal runs", () => {
  it("says nothing before the owner's yes, then the named line, with Remove disabled, and clears when the call ends", async () => {
    let finish: () => void = () => {};
    api.connectorUnpair.mockReturnValue(new Promise<void>((r) => (finish = r)));
    await open(maya);
    expect(q("person-removing")).toBeNull();
    q("person-remove")!.click();
    await settle();
    // The system question is open: no line yet.
    expect(q("person-removing")).toBeNull();
    started?.("dev1");
    await settle();
    expect(q("person-removing")?.textContent).toBe("Removing Maya and erasing Maya's cards. This can take a minute or two.");
    expect((q("person-remove") as HTMLButtonElement).disabled).toBe(true);
    finish();
    await settle();
    expect(q("person-removing")).toBeNull();
    expect(removal.peer).toBeNull();
  });

  it("uses the no-name form when the owner typed no name", async () => {
    api.connectorUnpair.mockReturnValue(new Promise(() => {}));
    await open(nameless);
    q("person-remove")!.click();
    await settle();
    started?.("dev2");
    await settle();
    expect(q("person-removing")?.textContent).toBe("Removing this friend and erasing their cards. This can take a minute or two.");
  });

  it("an event that comes after the call ended shows nothing", async () => {
    api.connectorUnpair.mockResolvedValue({});
    await open(maya);
    q("person-remove")!.click();
    await settle();
    started?.("dev1");
    await settle();
    expect(q("person-removing")).toBeNull();
    expect(removal.peer).toBeNull();
  });

  it("is not shown for another person's removal, and a refused removal clears it", async () => {
    api.connectorUnpair.mockRejectedValue({ code: "not_confirmed" });
    await open(maya);
    started?.("someone-else");
    await settle();
    expect(q("person-removing")).toBeNull();
    q("person-remove")!.click();
    await settle();
    expect(q("person-removing")).toBeNull();
    expect(removal.peer).toBeNull();
  });
});
