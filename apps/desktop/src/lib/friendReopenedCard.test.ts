// @vitest-environment happy-dom
//
// C53 (#1454, Tess, Linux app, 17 Dec): a card reopened from "All cards" shows what the friend asked, as the friend's
// page does, a card back not done too. The page's own list and table, mounted as the app mounts them, on a channel
// the test drives.
import { afterEach, describe, expect, it, vi } from "vitest";
import { mountFriendPage, type PageChannel } from "./friendPage";

vi.mock("./api", () => ({ api: { openBetaTerms: vi.fn(async () => {}) } }));

const ASKED = "Find me a quiet cafe near the station";

function setup() {
  const sent: Array<Record<string, unknown>> = [];
  let listener: (m: Record<string, unknown>) => void = () => {};
  const channel: PageChannel = {
    send: (m) => void sent.push(m),
    subscribe: (l) => {
      listener = l;
      return () => {};
    },
    stop: () => {},
  };
  const root = document.createElement("div");
  document.body.append(root);
  const page = mountFriendPage(root, {
    ownerName: "Sam",
    sixWordPair: false,
    channel,
    store: { get: async () => undefined, put: async () => {} },
    newId: () => "page-1",
  });
  listener({ type: "presence", reachable: true, sharingOn: true, paused: false, ownerName: "Sam" });
  listener({ type: "cards", ownerName: "Sam", cards: [], somethingElse: true });
  return { root, page, sent, emit: (m: Record<string, unknown>) => listener(m) };
}

const settle = () => new Promise((r) => setTimeout(r, 0));
const click = (el: Element | null) => (el as HTMLElement).click();
const box = (root: HTMLElement) => root.querySelector("textarea.own-words") as HTMLTextAreaElement | null;

async function openFromAllCards(root: HTMLElement) {
  click(root.querySelector("button.card-row-button"));
  await settle();
}

async function openFromYourCards(root: HTMLElement) {
  click(root.querySelector("button.mine-row-button"));
  await settle();
}

function type(root: HTMLElement, text: string) {
  const b = box(root)!;
  b.value = text;
  b.dispatchEvent(new Event("input", { bubbles: true }));
}

const notDone = {
  id: "page-1",
  cardId: "something-else",
  title: "",
  hand: "friend",
  state: "not_done",
  reason: "agent_failed",
  cause: { code: "agent_failed" },
  versions: [],
};

afterEach(() => {
  document.body.replaceChildren();
});

describe("a card reopened from All cards shows what the friend asked (C53)", () => {
  it("a card left with words in its box and opened again from All cards shows them", async () => {
    const { root, page } = setup();
    await openFromAllCards(root);
    type(root, ASKED);
    click(root.querySelector("button.hands-back"));
    await openFromAllCards(root);
    expect(box(root)!.value).toBe(ASKED);
    page.stop();
  });

  it("a card passed and back not done, opened from All cards or Your cards, shows what was asked", async () => {
    const { root, page, emit } = setup();
    await openFromAllCards(root);
    type(root, ASKED);
    emit({ type: "task", task: { ...notDone } });
    click(root.querySelector("button.hands-back"));
    await openFromYourCards(root);
    expect(root.querySelector(".hands-heading")?.textContent).toBe("Back with you: not done");
    expect(box(root)!.value).toBe(ASKED);
    click(root.querySelector("button.hands-back"));
    await openFromAllCards(root);
    expect(box(root)!.value).toBe(ASKED);
    page.stop();
  });
});
