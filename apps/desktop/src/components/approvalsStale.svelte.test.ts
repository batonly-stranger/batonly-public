// @vitest-environment happy-dom
//
// #1326: the stale lines review rounds 2 to 5 found in the approvals window, each as the person would see it. Only
// the window and literal words: so the same file runs against the code of the round that found each case.

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ApprovalsState, ApprovalView } from "../lib/types";

vi.mock("../lib/api", () => ({ api: { cardBoxOpen: vi.fn(), connectorResume: vi.fn() } }));

import { api } from "../lib/api";
import ApprovalsDialog from "./ApprovalsDialog.svelte";

const mocked = vi.mocked(api);
let mounted: Record<string, unknown>[] = [];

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

async function settle() {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
}
async function wait() {
  vi.advanceTimersByTime(1_500);
  await settle();
}
const clean = (s: string | null | undefined) => s?.replace(/[⁨⁩]/g, "").replace(/\s+/g, " ").trim() ?? "";
const page = () => clean(document.body.textContent);
const byId = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`);
const row = (id: string) => document.body.querySelector<HTMLElement>(`article[data-task="${id}"]`)!;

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

async function open(more: { running?: boolean; turnOn?: boolean; note?: string | null; ids?: string[] } = {}) {
  const props = $state<{ info: ApprovalsState; onClose: () => void; onRefresh: () => void; onTurnOn?: () => void; note?: string | null }>({
    info: { available: true, running: more.running ?? true, problem: null, items: (more.ids ?? ["t1"]).map(request) },
    onClose: vi.fn(),
    onRefresh: vi.fn(),
    ...(more.turnOn ? { onTurnOn: vi.fn() } : {}),
    ...(more.note !== undefined ? { note: more.note } : {}),
  });
  mounted.push(mount(ApprovalsDialog, { target: document.body, props }));
  flushSync();
  await wait();
  return {
    props,
    async running(on: boolean) {
      props.info = { ...props.info, running: on };
      flushSync();
      await settle();
    },
    async items(ids: string[]) {
      props.info = { ...props.info, items: ids.map(request) };
      flushSync();
      await settle();
      await wait();
    },
  };
}
/** Press "Open" on `id` and have it refused with `code` (C47: the window's one button on a card). */
async function refuse(id: string, code: string) {
  mocked.cardBoxOpen.mockRejectedValueOnce({ code, params: {} });
  const b = [...row(id).querySelectorAll<HTMLButtonElement>("button")].find((x) => clean(x.textContent) === "Open")!;
  b.click();
  flushSync();
  await settle();
  await wait();
}
async function resume(answer: "done" | "declined") {
  if (answer === "done") mocked.connectorResume.mockResolvedValueOnce({});
  else mocked.connectorResume.mockRejectedValueOnce({ code: "not_confirmed", params: {} });
  byId("resume")!.click();
  flushSync();
  await settle();
}

describe("stale lines from review rounds 2 to 5", () => {
  it("r2: after a successful resume, nothing says sharing is paused now or points at a gone button", async () => {
    await open();
    await refuse("t1", "sharing_paused");
    await resume("done");
    expect(page()).toContain("Sharing is on again");
    expect(page()).not.toMatch(/Sharing is paused|press “Resume|at the top of this window/);
  });

  it("r2: a 'connector isn't running' row line goes once it runs", async () => {
    const w = await open({ running: false });
    await refuse("t1", "connector_not_running");
    expect(clean(row("t1").textContent)).toContain("isn't running, so it can't act on this now");
    await w.running(true);
    expect(clean(row("t1").textContent)).not.toContain("isn't running");
  });

  it("r3: 'Sharing is on again' goes when the connector stops", async () => {
    const w = await open();
    await refuse("t1", "sharing_paused");
    await resume("done");
    await w.running(false);
    expect(page()).not.toContain("Sharing is on again");
  });

  it("r3: a queued decision's 'running again' line goes back when the connector stops again", async () => {
    const w = await open({ running: false });
    await refuse("t1", "queued_not_running");
    await w.running(true);
    await w.running(false);
    expect(clean(row("t1").textContent)).not.toContain("running again");
  });

  it("r4: no Resume button while the connector is stopped, and it comes back when it runs", async () => {
    const w = await open();
    await refuse("t1", "sharing_paused");
    await resume("declined");
    await w.running(false);
    expect(byId("resume")).toBeNull();
    await w.running(true);
    expect(byId("resume")).not.toBeNull();
  });

  it("r4: without the app's button, the way on is said once", async () => {
    await open({ running: false });
    await refuse("t1", "connector_not_running");
    expect(page().split("Start sharing on this computer again.").length - 1).toBe(1);
  });

  it("r5: the 'can't open now' line goes once the connector runs, and does not come back", async () => {
    const note = "Batonly couldn't open sharing just now, because another Batonly window is open or sharing is being looked at. Close the other window, wait a moment, then press “Turn sharing on” again.";
    const w = await open({ running: false, turnOn: true, note });
    expect(page()).toContain("couldn't open sharing just now");
    await w.running(true);
    expect(page()).not.toContain("couldn't open sharing just now");
    await w.running(false);
    expect(page()).not.toContain("couldn't open sharing just now");
  });

  it("r5 (found while fixing): a second failed Turn sharing on shows its line again, though the words are the same", async () => {
    const note = "Batonly couldn't open sharing just now, because another Batonly window is open or sharing is being looked at. Close the other window, wait a moment, then press “Turn sharing on” again.";
    const w = await open({ running: false, turnOn: true, note: null });
    // As the app does when the sharing screens can't open now: the same line each time.
    w.props.onTurnOn = () => {
      w.props.note = note;
    };
    flushSync();
    byId("turn-on")!.click();
    flushSync();
    await settle();
    expect(page()).toContain("couldn't open sharing just now");
    await w.running(true);
    await w.running(false);
    expect(page()).not.toContain("couldn't open sharing just now");
    byId("turn-on")!.click();
    flushSync();
    await settle();
    expect(page()).toContain("couldn't open sharing just now");
  });

  it("r5: a canceled (gone) paused request still gets the way on when the connector stops", async () => {
    const w = await open();
    await refuse("t1", "sharing_paused");
    await w.items([]);
    await w.running(false);
    expect(byId("not-running")).not.toBeNull();
  });

  it("r5: a resume answer that comes after the connector stopped does not say sharing is on again", async () => {
    const w = await open();
    await refuse("t1", "sharing_paused");
    let answer: (v: unknown) => void = () => {};
    mocked.connectorResume.mockReturnValueOnce(new Promise((r) => (answer = r)) as never);
    byId("resume")!.click();
    flushSync();
    await settle();
    await w.running(false);
    answer({});
    await settle();
    expect(page()).not.toContain("Sharing is on again");
    await w.running(true);
    expect(page()).not.toContain("Sharing is on again");
  });

  it("r5: a decision the connector said it was busy with does not say so once it stopped", async () => {
    const w = await open();
    await refuse("t1", "queued_waiting");
    expect(clean(row("t1").textContent)).toContain("busy");
    await w.running(false);
    expect(clean(row("t1").textContent)).not.toMatch(/busy|acting on your decision now/);
  });
});
