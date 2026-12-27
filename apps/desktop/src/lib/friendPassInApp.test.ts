// @vitest-environment happy-dom
//
// C53 (#1454; Tess, Mac, 17 Dec): "Pass to your friend's agent" in the app's "Use a friend's agent" did nothing, while
// the same page passed in a browser. The app's web view may not be a secure context, and there `crypto.randomUUID` is
// missing. Here the page is mounted as the app mounts it (`mountFriendPage` on `openFriendChannel`, the real `api`),
// in a web view with no `randomUUID` and `isSecureContext` false; only Tauri's `invoke` and `listen` are replaced. A
// press sends `send_task`, and a press that fails writes one `friend_pass_failed` line, a code only.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import { openFriendChannel } from "./friendChannel";
import { mountFriendPage } from "./friendPage";
import { newPageId } from "./pageId";
import { refusalSlip } from "../../../friend-page/src/hands/moment.mjs";
import { handsWords } from "../../../friend-page/src/hands/strings.mjs";

const OWNER = "own".padEnd(43, "o");
const WORDS = "secret card words 4711";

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
  cards: [
    {
      id: "loan",
      title: "Loan calculator",
      sentence: [{ text: "Work out " }, { gap: "what", word: WORDS }],
      allows_file: false,
    },
  ],
  card_revision: 1,
};

const SENT_TASK = {
  local_id: "l1",
  task_id: null,
  context_id: "c1",
  agent_key: `${OWNER}/hermes`,
  skill_id: "loan",
  delivery: "queued",
  state: null,
  reason: null,
  reason_params: {},
  status_message: null,
  artifacts: [],
  created_at: "2026-12-17T08:00:00Z",
  updated_at: "2026-12-17T08:00:00Z",
};

const realCrypto = globalThis.crypto;
let root: HTMLElement;
let page: { stop(): void } | null = null;
let sendTask: (req: unknown) => Promise<unknown>;
let agentCards: Array<Record<string, unknown>>;

const calls = (name: string) => invoke.mock.calls.filter((c) => c[0] === name);
const notes = () => calls("friend_pass_failed").map((c) => (c[1] as { code: string }).code);

beforeEach(() => {
  // The app's web view as Tess's Mac may have it: no secure context, so no `randomUUID`.
  const insecure = { getRandomValues: realCrypto.getRandomValues.bind(realCrypto) };
  vi.stubGlobal("crypto", insecure);
  vi.stubGlobal("isSecureContext", false);
  if (typeof window !== "undefined" && window.crypto !== insecure) {
    Object.defineProperty(window, "crypto", { value: insecure, configurable: true });
  }
  sendTask = async () => SENT_TASK;
  agentCards = AGENT.cards;
  invoke.mockReset();
  invoke.mockImplementation(async (cmd: string, args?: { request?: unknown }) => {
    if (cmd === "list_agents") return [{ ...AGENT, cards: agentCards }];
    if (cmd === "list_tasks") return [];
    if (cmd === "send_task") return sendTask(args?.request);
    return undefined;
  });
  root = document.createElement("div");
  document.body.replaceChildren(root);
});

afterEach(() => {
  page?.stop();
  page = null;
  vi.unstubAllGlobals();
  if (typeof window !== "undefined") Object.defineProperty(window, "crypto", { value: realCrypto, configurable: true });
});

type Channel = ReturnType<typeof openFriendChannel>;

/** Mount the page as `FriendsAgent.svelte` does and open the card's table. */
async function openCard(o: { newId?: () => string; wrap?: (c: Channel) => Channel } = {}) {
  const real = openFriendChannel({ owner: OWNER, ownerName: "Sam" });
  const channel = o.wrap ? o.wrap(real) : real;
  const store = { get: async () => ({ date: "2026-12-15" }), put: async () => {} };
  page = mountFriendPage(root, { ownerName: "Sam", sixWordPair: false, channel, store, newId: o.newId });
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

/** The page's own handlers and the channel's send are done. */
const settle = () => new Promise((r) => setTimeout(r, 20));

/**
 * Press, where a handler of the page's throws. A web view reports such an error on the window (an `error` event) and
 * goes on; happy-dom here throws it out of `click()`, so the test reports it on the window as the web view would.
 */
async function pressThrowing(pass: HTMLButtonElement) {
  const swallow = (e: Event) => e.preventDefault();
  window.addEventListener("error", swallow);
  try {
    pass.click();
  } catch (error) {
    window.dispatchEvent(new ErrorEvent("error", { error, message: String((error as Error)?.message ?? "") }));
  }
  await settle();
  window.removeEventListener("error", swallow);
}

describe("Pass in the app's web view, with no secure context (C53)", () => {
  it("the web view here is the one Tess's Mac has: no randomUUID, not a secure context", () => {
    expect(typeof (globalThis.crypto as Partial<Crypto>).randomUUID).toBe("undefined");
    expect(globalThis.isSecureContext).toBe(false);
    expect(typeof globalThis.crypto.getRandomValues).toBe("function");
  });

  it("the page's ID is made without randomUUID, as a version 4 UUID", () => {
    const id = newPageId();
    expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(newPageId()).not.toBe(id);
  });

  it("pressing Pass sends send_task with the card, and app.log gets no line", async () => {
    const pass = await openCard();
    pass.click();
    await vi.waitFor(() => expect(calls("send_task")).toHaveLength(1));
    const { request } = calls("send_task")[0]![1] as { request: Record<string, unknown> };
    expect(request).toMatchObject({ agent_key: `${OWNER}/hermes`, skill_id: "loan", card: { gaps: [WORDS], card_revision: 1 } });
    await settle();
    expect(notes()).toEqual([]);
  });

  it("an ID that cannot be made: app.log gets id_failed, once, with no card words", async () => {
    const pass = await openCard({
      newId: () => {
        throw new Error(WORDS);
      },
    });
    await pressThrowing(pass);
    expect(calls("send_task")).toHaveLength(0);
    expect(notes()).toEqual(["id_failed"]);
    expect(JSON.stringify(calls("friend_pass_failed"))).not.toContain("secret");
  });

  it("the ID as the app made it before (randomUUID) is what stops the press here: nothing sent, id_failed", async () => {
    const pass = await openCard({ newId: () => (globalThis.crypto as Crypto).randomUUID() });
    await pressThrowing(pass);
    expect(calls("send_task")).toHaveLength(0);
    expect(notes()).toEqual(["id_failed"]);
  });

  it("an error thrown in the page during the press: app.log gets page_error, with no words of the error", async () => {
    const pass = await openCard({
      wrap: (c) => ({
        ...c,
        send(m: Parameters<Channel["send"]>[0]) {
          if (m.type === "pass_card") throw new Error(WORDS);
          c.send(m);
        },
      }),
    });
    await pressThrowing(pass);
    expect(calls("send_task")).toHaveLength(0);
    expect(notes()).toEqual(["page_error"]);
    expect(JSON.stringify(calls("friend_pass_failed"))).not.toContain("secret");
  });

  it("after a pass the app took, the Pass area is hidden: no second press can reach it, so no second send_task", async () => {
    const pass = await openCard();
    pass.click();
    await vi.waitFor(() => expect(calls("send_task")).toHaveLength(1));
    await settle();
    const again = root.querySelector<HTMLButtonElement>(".pass")!;
    expect(again.closest(".hands-pass")?.hasAttribute("hidden")).toBe(true);
  });

  it("a press that ends with nothing sent and no gap marked: app.log gets pass_not_sent", async () => {
    // No press of a person's gets here today (the button is hidden once the card is away, see above): a scripted
    // click on the hidden button stands in for one, to run the path that finds nothing sent.
    sendTask = () => new Promise(() => {}); // the app has not answered the first pass yet
    const pass = await openCard();
    pass.click();
    await vi.waitFor(() => expect(calls("send_task")).toHaveLength(1));
    await settle();
    expect(notes()).toEqual([]);
    root.querySelector<HTMLButtonElement>(".pass")!.click();
    await settle();
    expect(calls("send_task")).toHaveLength(1);
    expect(notes()).toEqual(["pass_not_sent"]);
  });

  it("an error from the page's listener after a pass that went: no line, the pass is not called failed", async () => {
    const pass = await openCard({
      wrap: (c) => ({
        ...c,
        subscribe(l: Parameters<Channel["subscribe"]>[0]) {
          return c.subscribe((m) => {
            if (m.type === "task") throw new Error(WORDS);
            l(m);
          });
        },
      }),
    });
    pass.click();
    await vi.waitFor(() => expect(calls("send_task")).toHaveLength(1));
    await settle();
    expect(notes()).toEqual([]);
  });

  it("an empty gap marked on the press is said on the gap: no line", async () => {
    const card = { ...AGENT.cards[0]!, sentence: [{ text: "Work out " }, { gap: "what" }] };
    agentCards = [card];
    const pass = await openCard();
    pass.click();
    await settle();
    expect(root.querySelector('[aria-invalid="true"]')).not.toBeNull();
    expect(calls("send_task")).toHaveLength(0);
    expect(notes()).toEqual([]);
  });

  it("a send the app refuses: the card is back with the friend with its slip, Pass sends again, and app.log gets the code", async () => {
    let refuse = true;
    sendTask = async () => (refuse ? Promise.reject({ code: "send_failed", params: { text: WORDS } }) : SENT_TASK);
    const pass = await openCard();
    pass.click();
    await vi.waitFor(() => expect(notes()).toEqual(["send_failed"]));
    await settle();
    // The page's own slip for a refused pass (hands-view.mjs `receive`, `error`): no words of this PR's.
    const said = root.querySelector(".hands-said")?.textContent;
    expect(said).toBe(refusalSlip("send_failed", handsWords("Sam"), "Sam"));
    expect(said).not.toBe("");
    expect(JSON.stringify(calls("friend_pass_failed"))).not.toContain("secret");
    refuse = false;
    root.querySelector<HTMLButtonElement>(".pass")!.click();
    await vi.waitFor(() => expect(calls("send_task")).toHaveLength(2));
    await settle();
    expect(notes()).toEqual(["send_failed"]);
  });
});
