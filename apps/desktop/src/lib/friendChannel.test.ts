// C53 (#1454): the friend's page's channel over the app's commands. The page's messages in and out, with the app's
// commands replaced; the page's own `pageTask` draws each card.
import { describe, expect, it, vi } from "vitest";
import { cardsMessage, openFriendChannel, pageTaskOf, type ChannelApi } from "./friendChannel";
import type { AgentSummary, SendTaskRequest, TaskView } from "./types";

const OWNER = "own".padEnd(43, "o");

const agent = (over: Partial<AgentSummary> = {}): AgentSummary =>
  ({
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
        id: "trip",
        title: "Plan a trip",
        sentence: [{ text: "Plan " }, { gap: "how long", word: "3 days" }, { text: " in " }, { gap: "where" }],
        allows_file: false,
      },
    ],
    card_revision: 4,
    ...over,
  }) as unknown as AgentSummary;

const task = (over: Partial<TaskView> = {}): TaskView =>
  ({
    local_id: "l1",
    task_id: null,
    context_id: "c1",
    agent_key: `${OWNER}/hermes`,
    skill_id: "trip",
    delivery: "queued",
    state: null,
    reason: null,
    reason_params: {},
    status_message: null,
    artifacts: [],
    created_at: "2026-12-16T10:00:00Z",
    updated_at: "2026-12-16T10:00:00Z",
    ...over,
  }) as unknown as TaskView;

describe("the page's cards from the app's agent", () => {
  it("each card with its gaps numbered in order, and the owner's words in them", () => {
    const m = cardsMessage(agent(), "Sam");
    expect(m).toMatchObject({ type: "cards", ownerName: "Sam", agentId: "hermes", cardRevision: 4, somethingElse: true });
    expect(m.cards[0]!.sentence).toEqual([
      { text: "Plan " },
      { gap: "g0", hint: "how long", options: [], value: "3 days" },
      { text: " in " },
      { gap: "g1", hint: "where", options: [], value: "" },
    ]);
  });

  it('"Something else" only where plain chat is not never', () => {
    expect(cardsMessage(agent({ plain_chat: "never" } as Partial<AgentSummary>), null).somethingElse).toBe(false);
  });
});

describe("a card as the page shows it", () => {
  it("passed, not taken yet: still with the friend, the owner's computer off", () => {
    const t = pageTaskOf([task()], "p1", "trip", "Plan a trip");
    expect(t).toMatchObject({ id: "p1", cardId: "trip", hand: "friend", state: "waiting" });
  });

  it("taken by the owner's computer: with the agent", () => {
    const t = pageTaskOf([task({ delivery: "delivered" })], "p1", "trip", null);
    expect(t).toMatchObject({ hand: "agent", state: "working" });
  });

  it("done: a version with the piece's text", () => {
    const done = task({
      state: "TASK_STATE_COMPLETED",
      artifacts: [{ name: "Trip", media_type: "text/markdown", text: "Day 1", size: 5 }] as TaskView["artifacts"],
    });
    const t = pageTaskOf([done], "p1", "trip", null);
    expect(t).toMatchObject({ hand: "friend", state: "done" });
    expect(t.versions).toHaveLength(1);
    expect(t.versions[0]).toMatchObject({ n: 1, text: "Day 1" });
  });

  it("asked a question: back with the friend, with the question", () => {
    const t = pageTaskOf([task({ state: "TASK_STATE_INPUT_REQUIRED", status_message: "Which month?" })], "p1", "trip", null);
    expect(t).toMatchObject({ hand: "friend", state: "question", question: "Which month?" });
  });

  it("taken back by the friend", () => {
    const t = pageTaskOf([task({ state: "TASK_STATE_CANCELED", reason: "canceled_by_requester" })], "p1", "trip", null);
    expect(t).toMatchObject({ state: "taken_back" });
  });
});

describe("the channel", () => {
  function commands(over: Partial<ChannelApi> = {}) {
    const sent: SendTaskRequest[] = [];
    const c: ChannelApi = {
      agents: vi.fn(async () => [agent()]),
      tasks: vi.fn(async () => [] as TaskView[]),
      send: vi.fn(async (req: SendTaskRequest) => {
        sent.push(req);
        return task({ local_id: "new", context_id: "ctx-new", skill_id: req.skill_id });
      }),
      answer: vi.fn(async () => task()),
      cancel: vi.fn(async () => task()),
      onTaskUpdated: vi.fn(async () => () => {}),
      onAgentsChanged: vi.fn(async () => () => {}),
      ...over,
    };
    return { c, sent };
  }

  it("says the agent is there and gives its cards", async () => {
    const { c } = commands();
    const ch = openFriendChannel({ owner: OWNER, ownerName: "Sam", commands: c });
    const got: Record<string, unknown>[] = [];
    ch.subscribe((m) => got.push(m));
    await ch.ready;
    ch.send({ type: "hello" });
    await vi.waitFor(() => expect(got.some((m) => m.type === "cards")).toBe(true));
    expect(got.find((m) => m.type === "presence")).toMatchObject({ reachable: true, sharingOn: true, ownerName: "Sam" });
  });

  it("a pass carries its card: the words in the gaps, the revision, the notes as the text", async () => {
    const { c, sent } = commands();
    const ch = openFriendChannel({ owner: OWNER, ownerName: "Sam", commands: c });
    const got: Record<string, unknown>[] = [];
    ch.subscribe((m) => got.push(m));
    await ch.ready;
    ch.send({ type: "pass_card", id: "p1", cardId: "trip", gaps: { g1: "Lisbon" }, notes: ["Cheap please"] });
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({
      agent_key: `${OWNER}/hermes`,
      skill_id: "trip",
      prompt: "Cheap please",
      card: { gaps: ["3 days", "Lisbon"], card_revision: 4 },
    });
    await vi.waitFor(() => expect(got.some((m) => m.type === "task")).toBe(true));
    expect((got.find((m) => m.type === "task")!.task as { id: string }).id).toBe("p1");
  });

  it("a card the agent does not offer is refused, and nothing is sent", async () => {
    const { c, sent } = commands();
    const ch = openFriendChannel({ owner: OWNER, ownerName: null, commands: c });
    const got: Record<string, unknown>[] = [];
    ch.subscribe((m) => got.push(m));
    await ch.ready;
    ch.send({ type: "pass_card", id: "p2", cardId: "nope" });
    await vi.waitFor(() => expect(got.some((m) => m.type === "error")).toBe(true));
    expect(got.find((m) => m.type === "error")).toMatchObject({ replyTo: "p2", code: "unknown_card" });
    expect(sent).toHaveLength(0);
  });

  it("another owner's tasks are not this channel's", async () => {
    const other = "oth".padEnd(43, "x");
    const { c } = commands({
      tasks: vi.fn(async () => [task(), task({ local_id: "x", context_id: "cx", agent_key: `${other}/a` })]),
    });
    const ch = openFriendChannel({ owner: OWNER, ownerName: null, commands: c });
    const got: Record<string, unknown>[] = [];
    ch.subscribe((m) => got.push(m));
    await ch.ready;
    ch.send({ type: "list_tasks" });
    await vi.waitFor(() => expect(got.some((m) => m.type === "tasks")).toBe(true));
    const tasks = got.find((m) => m.type === "tasks")!.tasks as Array<{ id: string }>;
    expect(tasks.map((t) => t.id)).toEqual(["l1"]);
  });
});
