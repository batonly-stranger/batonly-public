// @vitest-environment happy-dom
//
// C53 (#1454; Tess, Mac, 17 Dec): a card passed from "Use a friend's agent" with no note was refused by the app's own
// pre-check (validate.rs, an empty prompt), so nothing left. What the page hands the app is the friend's page's own
// shape (wire.mjs `passBody`): the friend's words in the card's gaps, and as text only the note, none with no note;
// B's connector builds the words (card.md, cards.rs `build_words`). Here the page is mounted as the app mounts it and
// the `send_task` request that leaves is read: the gaps in `card`, the prompt empty with no note and the note with one.
// The Rust side (validate_kind_tests.rs) lets a first pass with gaps and no text go, and still refuses an empty prompt
// without a card.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

import { openFriendChannel } from "./friendChannel";
import { mountFriendPage } from "./friendPage";

const OWNER = "own".padEnd(43, "o");
const GAP_WORDS = "a loan of 10,000 over 5 years";

const AGENT = {
  key: `${OWNER}/hermes`,
  peer_name: "Linux",
  agent_id: "hermes",
  name: "Hermes",
  description: "",
  skills: [{ id: "loan", name: "Loan calculator", description: "", needs_approval: false }],
  plain_chat: "auto",
  modes: [1],
  default_mode: 1,
  cards: [{ id: "loan", title: "Loan calculator", sentence: [{ text: "Work out " }, { gap: "what", word: GAP_WORDS }], allows_file: false }],
  card_revision: 3,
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

let root: HTMLElement;
let page: { stop(): void } | null = null;

beforeEach(() => {
  invoke.mockReset();
  invoke.mockImplementation(async (cmd: string) => {
    if (cmd === "list_agents") return [AGENT];
    if (cmd === "list_tasks") return [];
    if (cmd === "send_task") return SENT_TASK;
    return undefined;
  });
  root = document.createElement("div");
  document.body.replaceChildren(root);
});

afterEach(() => {
  page?.stop();
  page = null;
});

async function openCard() {
  const channel = openFriendChannel({ owner: OWNER, ownerName: null });
  const store = { get: async () => ({ date: "2026-12-15" }), put: async () => {} };
  page = mountFriendPage(root, { ownerName: null, sixWordPair: false, channel, store, newId: () => "p1" });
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

const sent = async () => {
  await vi.waitFor(() => expect(invoke.mock.calls.some((c) => c[0] === "send_task")).toBe(true));
  return (invoke.mock.calls.find((c) => c[0] === "send_task")![1] as { request: Record<string, unknown> }).request;
};

describe("a card passed from Use a friend's agent (C53)", () => {
  it("no note: the gaps go in card, and the prompt is empty, as the friend's page sends it", async () => {
    (await openCard()).click();
    const request = await sent();
    expect(request).toMatchObject({ agent_key: `${OWNER}/hermes`, skill_id: "loan", mode: 1, card: { gaps: [GAP_WORDS], card_revision: 3 } });
    expect(request.prompt).toBe("");
  });

  it("with a note: the note is the prompt, and the gaps still go in card", async () => {
    await openCard();
    root.querySelector<HTMLButtonElement>(".add-note")!.click();
    const note = await vi.waitFor(() => {
      const t = root.querySelector<HTMLTextAreaElement>(".note-slip textarea");
      if (!t) throw new Error("no note yet");
      return t;
    });
    note.value = "monthly payments please";
    note.dispatchEvent(new Event("input"));
    root.querySelector<HTMLButtonElement>(".pass")!.click();
    const request = await sent();
    expect(request).toMatchObject({ card: { gaps: [GAP_WORDS], card_revision: 3 } });
    expect(request.prompt).toBe("monthly payments please");
  });
});
