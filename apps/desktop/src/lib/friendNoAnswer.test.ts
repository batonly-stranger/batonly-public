// @vitest-environment happy-dom
//
// C53 (#1454; Should line, 17 Dec): in the app, a pass that `send_task` does not answer goes back into the friend's
// hand after NO_ANSWER_MS with Dee's slip and "Pass it again". "Pass it again" passes the same card (the same ID) and
// never makes a second `send_task` while the first has not answered (Petra). A late answer takes the card on as it
// says. The page is mounted as `FriendsAgent.svelte` mounts it; only Tauri's `invoke` and `listen` are replaced.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import { openFriendChannel } from "./friendChannel";
import { mountFriendPage, termsStore, type PageChannel } from "./friendPage";
import { FRIEND_TERMS_AGREED, type KeptStorage } from "./kept";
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

const SLIP = "Sam's agent didn't answer, so this card may not have reached it. Pass it again.";
const NO_NAME_SLIP = "Your friend's agent didn't answer, so this card may not have reached it. Pass it again.";

let root: HTMLElement;
let page: { stop(): void } | null = null;
// The app's answers to `send_task`, in order: each a promise the test settles.
let answers: Array<{ resolve(v: unknown): void; reject(e: unknown): void }>;
let pageSent: Array<Record<string, unknown>>;

const calls = (name: string) => invoke.mock.calls.filter((c) => c[0] === name);
const said = () => root.querySelector(".hands-said")?.textContent ?? "";
const passAgain = () => root.querySelector<HTMLButtonElement>(".hands-pass-again");

beforeEach(() => {
  answers = [];
  pageSent = [];
  invoke.mockReset();
  invoke.mockImplementation(async (cmd: string) => {
    if (cmd === "list_agents") return [AGENT];
    if (cmd === "list_tasks") return [];
    if (cmd === "send_task") return new Promise((resolve, reject) => answers.push({ resolve, reject }));
    return undefined;
  });
  root = document.createElement("div");
  document.body.replaceChildren(root);
});

afterEach(() => {
  page?.stop();
  page = null;
  vi.useRealTimers();
});

/** A store that always says the terms were agreed on 15 Dec and keeps nothing. */
const fixedStore = () =>
  ({ get: async () => ({ date: "2026-12-15" }), put: async () => {} }) as unknown as ReturnType<typeof termsStore>;

/** The app's own terms store (`termsStore`) over a kept map, so the test reads what is kept. */
function keptMap(start: string | null) {
  const m = new Map<string, string>();
  if (start !== null) m.set(FRIEND_TERMS_AGREED, start);
  const kept: KeptStorage = {
    getItem: (k) => m.get(k) ?? null,
    setItem: (k, v) => void m.set(k, v),
    removeItem: (k) => void m.delete(k),
    key: (i) => [...m.keys()][i] ?? null,
    get length() {
      return m.size;
    },
  };
  return { store: termsStore(kept), agreed: () => kept.getItem(FRIEND_TERMS_AGREED) };
}

/** Mount as `FriendsAgent.svelte` does, open the card, then the fake clock. */
async function openCard(ownerName: string | null = "Sam", store: Parameters<typeof mountFriendPage>[1]["store"] = fixedStore()) {
  const inner = onePassPerCard(openFriendChannel({ owner: OWNER, ownerName }));
  // What the page sends, seen before the one-pass rule.
  const channel: PageChannel = {
    send: (m) => {
      pageSent.push(m);
      inner.send(m);
    },
    subscribe: (l) => inner.subscribe(l),
    stop: () => inner.stop(),
  };
  page = mountFriendPage(root, { ownerName, sixWordPair: false, channel, store });
  const row = await vi.waitFor(() => {
    const b = root.querySelector<HTMLButtonElement>(".card-row-button");
    if (!b) throw new Error("no card row yet");
    return b;
  });
  row.click();
  const pass = await vi.waitFor(() => {
    const b = root.querySelector<HTMLButtonElement>(".pass");
    if (!b) throw new Error("no Pass button yet");
    return b;
  });
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  return pass;
}

/** The fake clock on by `ms`, with the promises in between. */
const wait = (ms: number) => vi.advanceTimersByTimeAsync(ms);
const passIds = () => pageSent.filter((m) => m.type === "pass_card").map((m) => m.id);

describe("a pass the app does not answer (C53)", () => {
  it("is back with the friend after NO_ANSWER_MS, with Dee's slip and Pass it again", async () => {
    expect(NO_ANSWER_MS).toBe(90_000);
    (await openCard()).click();
    await wait(0);
    expect(calls("send_task")).toHaveLength(1);
    await wait(NO_ANSWER_MS - 1);
    expect(said()).toBe("");
    expect(passAgain()).toBeNull();
    await wait(1);
    expect(said()).toBe(SLIP);
    expect(passAgain()).not.toBeNull();
  });

  it("with no name: Your friend's agent", async () => {
    (await openCard(null)).click();
    await wait(NO_ANSWER_MS);
    expect(said()).toBe(NO_NAME_SLIP);
  });

  it("Pass it again passes the same card (the same ID), and no second send_task goes while the first has not answered", async () => {
    (await openCard()).click();
    await wait(NO_ANSWER_MS);
    passAgain()!.click();
    await wait(0);
    expect(passIds()).toHaveLength(2);
    expect(passIds()[1]).toBe(passIds()[0]);
    expect(calls("send_task")).toHaveLength(1);
    expect(said()).toBe("");
    // Its answer is the answer to both: the card goes on, and no slip comes after another wait.
    answers[0]!.resolve(SENT_TASK);
    await wait(NO_ANSWER_MS);
    expect(said()).not.toBe(SLIP);
    expect(passAgain()).toBeNull();
    expect(calls("send_task")).toHaveLength(1);
  });

  it("a late answer: the card goes on as a sent card, and the slip goes", async () => {
    (await openCard()).click();
    await wait(NO_ANSWER_MS);
    expect(said()).toBe(SLIP);
    answers[0]!.resolve(SENT_TASK);
    await wait(0);
    expect(said()).not.toBe(SLIP);
    expect(passAgain()).toBeNull();
    expect(root.querySelector(".hands")?.getAttribute("data-moment")).not.toBe("sent");
  });

  it("a send the app refused may be passed again: a second send_task, as nothing went the first time", async () => {
    (await openCard()).click();
    await wait(NO_ANSWER_MS);
    answers[0]!.reject({ code: "send_failed" });
    await wait(0);
    root.querySelector<HTMLButtonElement>(".pass")!.click();
    await wait(0);
    expect(calls("send_task")).toHaveLength(2);
    expect(passIds()).toHaveLength(2);
  });

  describe("the card closed and opened again while its pass waits (Petra, 17 Dec)", () => {
    const moment = () => root.querySelector(".hands")?.getAttribute("data-moment");
    async function reopen() {
      root.querySelector<HTMLButtonElement>(".hands-back")!.click();
      await wait(0);
      root.querySelector<HTMLButtonElement>(".card-row-button")!.click();
      await wait(0);
    }

    it("opens waiting; after the wait, the slip, and Pass it again sends the same ID: one send_task", async () => {
      (await openCard()).click();
      await wait(1000);
      await reopen();
      expect(moment()).toBe("sent");
      expect(root.querySelector(".hands-pass")?.hasAttribute("hidden")).toBe(true);
      await wait(NO_ANSWER_MS);
      expect(said()).toBe(SLIP);
      passAgain()!.click();
      await wait(0);
      expect(passIds()).toHaveLength(2);
      expect(passIds()[1]).toBe(passIds()[0]);
      expect(calls("send_task")).toHaveLength(1);
    });

    it("closed with its slip: opens with the slip and Pass it again, the same ID", async () => {
      (await openCard()).click();
      await wait(NO_ANSWER_MS);
      await reopen();
      // A new table's first draw is read as the page is read, not announced: the slip is on the card.
      expect(root.querySelector(".hands-slip-text")?.textContent).toBe(SLIP);
      passAgain()!.click();
      await wait(0);
      expect(passIds()[1]).toBe(passIds()[0]);
      expect(calls("send_task")).toHaveLength(1);
    });

    it("answered while closed: opens with the answer, no slip, no wait", async () => {
      (await openCard()).click();
      await wait(1000);
      root.querySelector<HTMLButtonElement>(".hands-back")!.click();
      await wait(0);
      answers[0]!.resolve(SENT_TASK);
      await wait(0);
      root.querySelector<HTMLButtonElement>(".card-row-button")!.click();
      await wait(0);
      expect(moment()).not.toBe("sent");
      await wait(NO_ANSWER_MS);
      expect(said()).not.toBe(SLIP);
      expect(passAgain()).toBeNull();
      expect(calls("send_task")).toHaveLength(1);
    });

    it("refused while closed: opens with the refused slip, and Pass makes the card go again", async () => {
      (await openCard()).click();
      await wait(1000);
      root.querySelector<HTMLButtonElement>(".hands-back")!.click();
      await wait(0);
      answers[0]!.reject({ code: "send_failed" });
      await wait(0);
      root.querySelector<HTMLButtonElement>(".card-row-button")!.click();
      await wait(0);
      // The page's own refused slip (no words of this PR's), on the card; a new table's first draw is not announced.
      expect(root.querySelector(".hands-slip-text")?.textContent).toBe(refusalSlip("send_failed", handsWords("Sam"), "Sam"));
      expect(moment()).not.toBe("sent");
      await wait(NO_ANSWER_MS);
      expect(root.querySelector(".hands-slip-text")?.textContent).not.toBe(SLIP);
      root.querySelector<HTMLButtonElement>(".pass")!.click();
      await wait(0);
      expect(calls("send_task")).toHaveLength(2);
    });

    // Randy, 17 Dec: a pass writes today's terms date at once; a refusal puts back the one from before it, also when the
    // card was closed meanwhile, in the store and on the card (its terms line).
    const termsLine = () => root.querySelector(".terms-line")?.textContent ?? null;

    it("refused while closed, a first pass: the record goes, and the card opens with the terms line it had", async () => {
      const k = keptMap(null);
      const pass = await openCard("Sam", k.store);
      const before = termsLine();
      expect(before).not.toBeNull();
      pass.click();
      await wait(0);
      expect(k.agreed()).not.toBeNull();
      root.querySelector<HTMLButtonElement>(".hands-back")!.click();
      await wait(0);
      answers[0]!.reject({ code: "send_failed" });
      await wait(0);
      expect(k.agreed()).toBeNull();
      root.querySelector<HTMLButtonElement>(".card-row-button")!.click();
      await wait(0);
      expect(root.querySelector(".hands-slip-text")?.textContent).toBe(refusalSlip("send_failed", handsWords("Sam"), "Sam"));
      expect(termsLine()).toBe(before);
    });

    it("refused after the card was closed and opened again while waiting: the older date comes back", async () => {
      const k = keptMap("2026-01-01");
      const pass = await openCard("Sam", k.store);
      const before = termsLine();
      pass.click();
      await wait(0);
      expect(k.agreed()).not.toBe("2026-01-01");
      await reopen();
      expect(moment()).toBe("sent");
      answers[0]!.reject({ code: "send_failed" });
      await wait(0);
      expect(k.agreed()).toBe("2026-01-01");
      expect(termsLine()).toBe(before);
    });
  });
});
