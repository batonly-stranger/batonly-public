// @vitest-environment happy-dom
//
// #1452 (C51), Randy's second review of 1684: "Resume sharing" that failed says to copy the details, so the window
// offers the button; one that was only declined does not.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ApprovalsState, ApprovalView } from "../lib/types";

vi.mock("../lib/api", () => ({ api: { cardBoxOpen: vi.fn(), connectorResume: vi.fn() } }));

import { api } from "../lib/api";
import ApprovalsDialog from "./ApprovalsDialog.svelte";

const mocked = vi.mocked(api);
let mounted: Record<string, unknown>[] = [];
const byId = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const clean = (s: string | null | undefined) => s?.replace(/\s+/g, " ").trim() ?? "";
async function settle() {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
}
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
  vi.useFakeTimers();
  mocked.cardBoxOpen.mockReset().mockResolvedValue(undefined);
  mocked.connectorResume.mockReset();
});
afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
  vi.useRealTimers();
});

function request(id: string): ApprovalView {
  return {
    task_id: id,
    requester_name: "Leo",
    requester_id: "DEVICEAAAAAAAAAAAAAAAAAAAAAA111111",
    agent_id: "research",
    skill_id: "send-email",
    kind: "task_start",
    message_id: `m-${id}`,
    parts: [{ type: "text", from: "requester", text: `Notes ${id}`, hidden: 0, unusual: 0 }],
    hidden: 0,
    unusual: 0,
    many_unusual: false,
    collapsed: [],
    files: 0,
    ready: true,
    unseen: [],
    deadline: null,
    view: `view-${id}`,
  } as ApprovalView;
}

async function openPaused() {
  const props = $state<{ info: ApprovalsState; onClose: () => void; onRefresh: () => void }>({
    info: { available: true, running: true, problem: null, items: [request("t1")] },
    onClose: vi.fn(),
    onRefresh: vi.fn(),
  });
  mounted.push(mount(ApprovalsDialog, { target: document.body, props }));
  flushSync();
  vi.advanceTimersByTime(1_500);
  await settle();
  // A card refused because sharing is paused is what shows "Resume sharing".
  mocked.cardBoxOpen.mockRejectedValueOnce({ code: "sharing_paused", params: {} });
  const open = [...document.body.querySelectorAll<HTMLButtonElement>("article[data-task=\"t1\"] button")].find((x) => clean(x.textContent) === "Open")!;
  open.click();
  flushSync();
  await settle();
  vi.advanceTimersByTime(1_500);
  await settle();
}

describe("Resume sharing that failed (C51)", () => {
  it("says to copy the details and offers Copy details with the code", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    await openPaused();
    expect(byId("resume")).not.toBeNull();
    mocked.connectorResume.mockRejectedValueOnce({ code: "something_new", params: {} });
    byId("resume")!.click();
    flushSync();
    await settle();
    expect(clean(byId("resumed")?.textContent)).toBe(
      "Resuming sharing from this window didn't work. Press “Resume sharing” to try again. If it keeps happening, copy the details for whoever helps you.",
    );
    const b = byId("resume-copy-details") as HTMLButtonElement;
    expect(b).not.toBeNull();
    b.click();
    await settle();
    expect(writeText).toHaveBeenCalledWith("Batonly stopped at: something_new");
  });

  it("a resume the person declined in the system question has no button", async () => {
    await openPaused();
    mocked.connectorResume.mockRejectedValueOnce({ code: "not_confirmed", params: {} });
    byId("resume")!.click();
    flushSync();
    await settle();
    expect(clean(byId("resumed")?.textContent)).toBe("You chose not to resume sharing from here.");
    expect(byId("resume-copy-details")).toBeNull();
  });
});
