// @vitest-environment happy-dom
//
// C53 (#1454; Tess, Mac, 17 Dec): a refused pass logged "pass failed: send_failed", yet the card looked unchanged:
// the red slip is drawn under the card, which in the app's 720 px window is below the window's edge, and nothing
// brought it into view. Here the page is mounted as the app mounts it; a refused `send_task` and a pass with no answer
// each put the slip in the DOM and scroll it into view. No layout in happy-dom: the scroll is read from the call.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
// The app's events, by name: a test sends one as Rust would (`task-updated`).
const handlers = vi.hoisted(() => new Map<string, (e: { payload: unknown }) => void>());
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (name: string, h: (e: { payload: unknown }) => void) => {
    handlers.set(name, h);
    return () => {};
  }),
}));

import { openFriendChannel } from "./friendChannel";
import { mountFriendPage } from "./friendPage";
import { NO_ANSWER_MS, onePassPerCard } from "./onePass";
import { refusalSlip } from "../../../friend-page/src/hands/moment.mjs";
import { handsWords } from "../../../friend-page/src/hands/strings.mjs";

const OWNER = "own".padEnd(43, "o");
const AGENT = {
  key: `${OWNER}/hermes`,
  peer_name: "Sam's Mac",
  agent_id: "hermes",
  name: "Hermes",
  description: "",
  skills: [],
  plain_chat: "auto",
  modes: [1],
  default_mode: 1,
  cards: [{ id: "loan", title: "Loan calculator", sentence: [{ text: "Work out " }, { gap: "what", word: "a loan" }], allows_file: false }],
  card_revision: 1,
};

let root: HTMLElement;
let page: { stop(): void } | null = null;
let sendTask: () => Promise<unknown>;
let scrolled: Element[];
// Focus and scroll, in the order they happened.
let events: Array<["focus" | "scroll", Element]>;
const realScroll = HTMLElement.prototype.scrollIntoView;
const realFocus = HTMLElement.prototype.focus;

beforeEach(() => {
  scrolled = [];
  events = [];
  HTMLElement.prototype.scrollIntoView = function (this: HTMLElement) {
    scrolled.push(this);
    events.push(["scroll", this]);
  };
  HTMLElement.prototype.focus = function (this: HTMLElement, o?: FocusOptions) {
    events.push(["focus", this]);
    realFocus.call(this, o);
  };
  invoke.mockReset();
  invoke.mockImplementation(async (cmd: string) => {
    if (cmd === "list_agents") return [AGENT];
    if (cmd === "list_tasks") return [];
    if (cmd === "send_task") return sendTask();
    return undefined;
  });
  root = document.createElement("div");
  document.body.replaceChildren(root);
});

afterEach(() => {
  page?.stop();
  page = null;
  HTMLElement.prototype.scrollIntoView = realScroll;
  HTMLElement.prototype.focus = realFocus;
  handlers.clear();
  vi.useRealTimers();
});

async function openCard() {
  const channel = onePassPerCard(openFriendChannel({ owner: OWNER, ownerName: "Sam" }));
  const store = { get: async () => ({ date: "2026-12-15" }), put: async () => {} };
  page = mountFriendPage(root, { ownerName: "Sam", sixWordPair: false, channel, store });
  const row = await vi.waitFor(() => {
    const b = root.querySelector<HTMLButtonElement>(".card-row-button");
    if (!b) throw new Error("no card row yet");
    return b;
  });
  row.click();
  return vi.waitFor(() => {
    const b = root.querySelector<HTMLButtonElement>(".pass");
    if (!b) throw new Error("no Pass button yet");
    return b;
  });
}

const slip = () => root.querySelector<HTMLElement>(".hands-slip");

describe("the slip of a pass that came back is brought into view (C53)", () => {
  it("send_task refused with send_failed: the red slip is on the card's table and scrolled into view", async () => {
    sendTask = async () => Promise.reject({ code: "send_failed" });
    (await openCard()).click();
    await vi.waitFor(() => expect(slip()?.hidden).toBe(false));
    expect(slip()?.querySelector(".hands-slip-text")?.textContent).toBe(refusalSlip("send_failed", handsWords("Sam"), "Sam"));
    expect(slip()?.getAttribute("data-tone")).toBe("red");
    expect(scrolled).toContain(slip());
  });

  it("a pass with no answer: the slip and Pass it again under it are scrolled into view, the button last", async () => {
    sendTask = () => new Promise(() => {});
    const pass = await openCard();
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    pass.click();
    await vi.advanceTimersByTimeAsync(NO_ANSWER_MS - 1);
    expect(scrolled).toEqual([]);
    await vi.advanceTimersByTimeAsync(1);
    expect(slip()?.hidden).toBe(false);
    expect(slip()?.querySelector(".hands-slip-text")?.textContent).toBe(handsWords("Sam").notAnswered);
    const again = root.querySelector<HTMLElement>(".hands-pass-again");
    const actions = root.querySelector<HTMLElement>(".hands-actions");
    expect(again).not.toBeNull();
    expect(actions?.hidden).toBe(false);
    expect(actions?.contains(again)).toBe(true);
    expect(scrolled).toEqual([slip(), actions]);
  });

  describe("a card closed while its pass waits and opened again (Randy, 17 Dec)", () => {
    async function closeAndReopen() {
      root.querySelector<HTMLButtonElement>(".hands-back")!.click();
      await vi.advanceTimersByTimeAsync(0);
      scrolled = [];
      root.querySelector<HTMLButtonElement>(".card-row-button")!.click();
      await vi.advanceTimersByTimeAsync(0);
    }

    it("refused while closed: the reopened card's refused slip is scrolled into view", async () => {
      let refuse: (e: unknown) => void = () => {};
      sendTask = () => new Promise((_, reject) => (refuse = reject));
      const pass = await openCard();
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      pass.click();
      await vi.advanceTimersByTimeAsync(0);
      root.querySelector<HTMLButtonElement>(".hands-back")!.click();
      await vi.advanceTimersByTimeAsync(0);
      refuse({ code: "send_failed" });
      await vi.advanceTimersByTimeAsync(0);
      scrolled = [];
      root.querySelector<HTMLButtonElement>(".card-row-button")!.click();
      await vi.advanceTimersByTimeAsync(0);
      expect(slip()?.querySelector(".hands-slip-text")?.textContent).toBe(refusalSlip("send_failed", handsWords("Sam"), "Sam"));
      expect(scrolled).toContain(slip());
    });

    it("no answer while closed: the reopened card's slip and Pass it again are scrolled into view", async () => {
      sendTask = () => new Promise(() => {});
      const pass = await openCard();
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      pass.click();
      await vi.advanceTimersByTimeAsync(NO_ANSWER_MS);
      await closeAndReopen();
      expect(slip()?.querySelector(".hands-slip-text")?.textContent).toBe(handsWords("Sam").notAnswered);
      expect(scrolled).toEqual([slip(), root.querySelector(".hands-actions")]);
    });
  });

  it("a pass that went: nothing is scrolled", async () => {
    sendTask = async () => ({
      local_id: "l1", task_id: null, context_id: "c1", agent_key: `${OWNER}/hermes`, skill_id: "loan", delivery: "queued",
      state: null, reason: null, reason_params: {}, status_message: null, artifacts: [],
      created_at: "2026-12-17T08:00:00Z", updated_at: "2026-12-17T08:00:00Z",
    });
    (await openCard()).click();
    await vi.waitFor(() => expect(invoke.mock.calls.some((c) => c[0] === "send_task")).toBe(true));
    await new Promise((r) => setTimeout(r, 20));
    expect(scrolled).toEqual([]);
  });

  it("a slip that comes while focus moves: the slip is brought into view after the focus, last (Randy, 17 Dec)", async () => {
    const queued = {
      local_id: "l1", task_id: "t1", context_id: "c1", agent_key: `${OWNER}/hermes`, skill_id: "loan", delivery: "queued",
      state: null, reason: null, reason_params: {}, status_message: null, artifacts: [],
      created_at: "2026-12-17T08:00:00Z", updated_at: "2026-12-17T08:00:00Z",
    };
    sendTask = async () => queued;
    (await openCard()).click();
    // Still with you, with its take-back button; the friend's focus on it.
    const takeBack = await vi.waitFor(() => {
      const b = root.querySelector<HTMLButtonElement>(".hands-take-back");
      if (!b) throw new Error("no take-back yet");
      return b;
    });
    takeBack.focus();
    events = [];
    scrolled = [];
    // The owner's computer: not done, with a cause whose slip offers no button (friends_route_unset, moment.mjs
    // NO_PASS_AGAIN_CAUSES); the take-back button goes, so focus moves to the heading in the same draw.
    const failed = { ...queued, delivery: "delivered", state: "TASK_STATE_FAILED", reason: "friends_route_unset", updated_at: "2026-12-17T08:01:00Z" };
    invoke.mockImplementation(async (cmd: string) => {
      if (cmd === "list_agents") return [AGENT];
      if (cmd === "list_tasks") return [failed];
      return undefined;
    });
    handlers.get("task-updated")!({ payload: failed });
    await vi.waitFor(() => expect(slip()?.hidden).toBe(false));
    const heading = root.querySelector(".hands-heading");
    expect(events).toEqual([
      ["focus", heading],
      ["scroll", slip()],
      // the slip offers no way button, so "Start another card" is brought into view too, after the slip
      ["scroll", root.querySelector(".hands-start-another")],
    ]);
  });
});
