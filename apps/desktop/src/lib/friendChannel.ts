// "Use a friend's agent" (C53, #1454): the friend's page's owner channel (`{ready, send, subscribe, stop, forget}`,
// friend-page/src/engine/owner-channel.mjs) made over the app's own commands, so the page's list, card table and
// glove run in the app unchanged. One channel per owner the app joined (an ordinary peer pinned here).
//
// What the page sends: `hello` (the cards again), `list_tasks`, `pass_card`, `answer`, `ask_change`, `take_back`.
// What it gets: `presence`, `cards`, `tasks`, `task`, `error {replyTo, code}`. A card's tasks are the app's tasks of
// one conversation (`context_id`), read into the engine's shape and drawn by the page's own `pageTask` (wire.mjs), so
// states, versions and causes are the page's exactly. Text only: nothing here draws a word.

import { pageTask } from "../../../friend-page/src/engine/wire.mjs";
import { api } from "./api";
import { newPageId } from "./pageId";
import { notePassFailed } from "./passNote";
import type { AgentSummary, CardPass, TaskView } from "./types";

export const SOMETHING_ELSE_ID = "something-else";

/** What the app's commands the channel uses (tests give their own). */
export interface ChannelApi {
  agents(): Promise<AgentSummary[]>;
  tasks(): Promise<TaskView[]>;
  send(req: import("./types").SendTaskRequest): Promise<TaskView>;
  answer(localId: string, text: string): Promise<TaskView>;
  cancel(localId: string): Promise<TaskView>;
  onTaskUpdated(h: (t: TaskView) => void): Promise<() => void>;
  onAgentsChanged(h: () => void): Promise<() => void>;
}

type PageMsg = Record<string, unknown> & { type: string; id?: string };
type Listener = (msg: Record<string, unknown>) => void;

/** The owner's agent of the app's agent list (the first, as the page shows one agent), or null. */
export function ownerAgent(agents: AgentSummary[], owner: string): AgentSummary | null {
  return agents.find((a) => a.key.startsWith(`${owner}/`)) ?? null;
}

/** The page's `cards` message from the app's agent summary (wire.mjs `cardsMessage`: the grant's cards only). */
export function cardsMessage(agent: AgentSummary, ownerName: string | null) {
  const cards = (agent.cards ?? []).map((c) => {
    let n = 0;
    const sentence = c.sentence.map((p) =>
      typeof p.gap === "string"
        ? { gap: `g${n++}`, hint: p.gap, options: [], value: p.word ?? "" }
        : { text: p.text ?? "" },
    );
    // No file goes with a card from the app yet: its "+ Add a file" needs the page's own file store (C38).
    return { id: c.id, title: c.title, sentence, allowsFile: false };
  });
  return {
    type: "cards",
    ownerName,
    cards,
    somethingElse: agent.plain_chat !== "never",
    agentId: agent.agent_id,
    cardRevision: agent.card_revision ?? 0,
  };
}

/** One app task in the engine's shape (`snapshotOf`), for `pageTask`. */
function engineTask(t: TaskView) {
  const params = (t.reason_params ?? {}) as Record<string, unknown>;
  const terminal =
    t.state === "TASK_STATE_COMPLETED" ||
    t.state === "TASK_STATE_FAILED" ||
    t.state === "TASK_STATE_CANCELED" ||
    t.state === "TASK_STATE_REJECTED";
  return {
    id: t.task_id ?? t.local_id,
    state: t.state,
    artifacts: (t.artifacts ?? []).map((a) => ({
      name: a.name,
      parts: typeof a.text === "string" ? [{ text: a.text }] : [],
    })),
    meta: {
      reason: t.reason ?? undefined,
      code: typeof params.code === "string" ? params.code : undefined,
      wall_clock_started_at: t.wall_clock_started_at ?? undefined,
      ended_at: terminal ? t.updated_at : undefined,
      web_pages: params.web_pages,
    },
    message: t.status_message ? { parts: [{ text: t.status_message }] } : null,
    changedAt: t.updated_at,
  };
}

/**
 * A card as the page shows it, from the app's tasks of its conversation (oldest first). `id`: the page's ID of the
 * card; `cardId`: its card (a skill, or "Something else"); `title`: the card's title when passed.
 */
export function pageTaskOf(conv: TaskView[], id: string, cardId: string, title: string | null) {
  const first = conv[0];
  const started = conv.filter((t) => t.state !== null);
  // Passed, no answer yet: the relay took it (`delivered`, `acked`: the owner's computer has it), it waits for the
  // owner's computer (`sending`, `queued`), or it waited too long (`expired`).
  let pending: { where: string; at?: string; change?: boolean } | null = null;
  if (started.length === 0 && first) {
    if (first.delivery === "expired") pending = { where: "waited_too_long", at: first.updated_at };
    else if (first.delivery === "delivered" || first.delivery === "acked") pending = { where: "owner_has_it", at: first.updated_at };
  }
  // A change asked for after a version: the newest task is unstarted (queued while the owner's computer is off, or
  // taken and not answered yet); the earlier versions stay.
  const tail = conv.at(-1);
  if (started.length > 0 && tail && tail.state === null) {
    const where =
      tail.delivery === "expired" ? "waited_too_long" : tail.delivery === "delivered" || tail.delivery === "acked" ? "owner_has_it" : "not_there_yet";
    pending = { where, at: tail.updated_at, change: true };
  }
  const rec = {
    id,
    cardId,
    title,
    passedAt: first?.created_at ?? null,
    tasks: started.map(engineTask),
    pending,
    takenBack: started.at(-1)?.reason === "canceled_by_requester",
  };
  return pageTask(rec as unknown as Parameters<typeof pageTask>[0]);
}

/** The card a conversation was passed with: its skill, or "Something else". */
const cardOfTask = (t: TaskView) => t.skill_id ?? SOMETHING_ELSE_ID;

/**
 * The channel for `owner` (its device ID), named `ownerName` (null: "your friend").
 * @returns the page's channel shape
 */
export function openFriendChannel({
  owner,
  ownerName,
  commands = api as unknown as ChannelApi,
  newId = newPageId,
  passFailed = notePassFailed,
}: {
  owner: string;
  ownerName: string | null;
  commands?: ChannelApi;
  newId?: () => string;
  /** A pass the channel could not send: its code goes to app.log (`friend_pass_failed`). */
  passFailed?: (code: string) => void;
}) {
  const listeners = new Set<Listener>();
  let stopped = false;
  let agent: AgentSummary | null = null;
  // The page's ID of each conversation (a pass made here), and back; after a restart the first task's local ID.
  const pageIdOf = new Map<string, string>();
  const contextOf = new Map<string, string>();
  const titleOf = new Map<string, string>();
  const unlisten: Array<() => void> = [];

  const emit = (msg: Record<string, unknown>) => {
    if (stopped) return;
    for (const l of [...listeners]) l(msg);
  };
  const mine = (t: TaskView) => t.agent_key.startsWith(`${owner}/`);
  const cardTitle = (cardId: string) => {
    const m = agent ? cardsMessage(agent, ownerName) : null;
    return m?.cards.find((c) => c.id === cardId)?.title ?? null;
  };

  /** Every conversation of this owner's, oldest task first. */
  async function conversations() {
    const all = (await commands.tasks()).filter(mine);
    const by = new Map<string, TaskView[]>();
    for (const t of all) {
      const list = by.get(t.context_id) ?? [];
      list.push(t);
      by.set(t.context_id, list);
    }
    for (const list of by.values()) list.sort((a, b) => a.created_at.localeCompare(b.created_at));
    return by;
  }

  function idFor(conv: TaskView[]) {
    const ctx = conv[0]!.context_id;
    let id = pageIdOf.get(ctx);
    if (!id) {
      id = conv[0]!.local_id;
      pageIdOf.set(ctx, id);
      contextOf.set(id, ctx);
    }
    return id;
  }

  const toPage = (conv: TaskView[]) => {
    const id = idFor(conv);
    const cardId = cardOfTask(conv[0]!);
    return pageTaskOf(conv, id, cardId, titleOf.get(id) ?? cardTitle(cardId));
  };

  async function readCards() {
    const agents = await commands.agents();
    agent = ownerAgent(agents, owner);
    emit({ type: "presence", ownerName, reachable: agent !== null, sharingOn: agent !== null, paused: agent?.unverified === true });
    if (agent) emit(cardsMessage(agent, ownerName));
  }

  async function listTasks() {
    const convs = await conversations();
    emit({ type: "tasks", tasks: [...convs.values()].map(toPage) });
  }

  async function taskChanged(t: TaskView) {
    if (!mine(t)) return;
    const conv = (await conversations()).get(t.context_id);
    if (conv) emit({ type: "task", task: toPage(conv) });
  }

  const fail = (replyTo: string | undefined, code: string) => emit({ type: "error", replyTo: replyTo ?? null, code });
  const codeOf = (e: unknown) =>
    typeof e === "object" && e !== null && typeof (e as { code?: unknown }).code === "string"
      ? (e as { code: string }).code
      : "send_failed";

  async function lastOf(pageId: string) {
    const ctx = contextOf.get(pageId);
    const conv = ctx ? (await conversations()).get(ctx) : undefined;
    return conv ? { conv, last: conv.at(-1)! } : null;
  }

  // A pass that does not go: the page says so, and app.log gets its code (C53, #1454).
  const passFail = (replyTo: string | undefined, code: string) => {
    passFailed(code);
    fail(replyTo, code);
  };

  async function passCard(msg: PageMsg) {
    if (!agent) return passFail(msg.id, "not_joined");
    const m = cardsMessage(agent, ownerName);
    const cardId = String(msg.cardId ?? "");
    const isElse = cardId === SOMETHING_ELSE_ID;
    const card = m.cards.find((c) => c.id === cardId);
    if ((!isElse && !card) || (isElse && !m.somethingElse)) return passFail(msg.id, "unknown_card");
    let prompt: string;
    let pass: CardPass | null = null;
    if (isElse) {
      prompt = String(msg.text ?? "").trim();
    } else {
      const given = (msg.gaps ?? {}) as Record<string, unknown>;
      const gaps = card!.sentence
        .filter((p) => "gap" in p)
        .map((p) => String(given[(p as { gap: string }).gap] ?? (p as { value: string }).value ?? "").trim());
      pass = { gaps, card_revision: m.cardRevision };
      const notes = (Array.isArray(msg.notes) ? msg.notes : []).map((n) => String(n).trim()).filter((n) => n !== "");
      prompt = notes.join("\n\n");
    }
    let t: TaskView;
    try {
      t = await commands.send({
        agent_key: agent.key,
        skill_id: isElse ? null : cardId,
        mode: 1,
        caps: {},
        prompt,
        attachments: [],
        card: pass,
      });
    } catch (e) {
      return passFail(msg.id, codeOf(e));
    }
    // The pass went: what follows is no failure of the pass, and app.log is not told one.
    const id = String(msg.id ?? newId());
    pageIdOf.set(t.context_id, id);
    contextOf.set(id, t.context_id);
    titleOf.set(id, isElse ? "" : (card?.title ?? ""));
    try {
      emit({ type: "task", task: toPage([t]) });
    } catch {
      // A listener of the page's threw; the card's next change (`taskChanged`) draws it again.
    }
  }

  async function onTaskMsg(msg: PageMsg) {
    const id = String(msg.id ?? "");
    const found = await lastOf(id);
    if (!found) return fail(msg.id, "unknown_task");
    const { conv, last } = found;
    try {
      if (msg.type === "answer") {
        if (last.state !== "TASK_STATE_INPUT_REQUIRED") return fail(msg.id, "bad_state");
        await commands.answer(last.local_id, String(msg.text ?? "").trim());
      } else if (msg.type === "ask_change") {
        if (!agent) return fail(msg.id, "not_joined");
        // "Ask for a change": in the card's conversation, naming Version 1 (its task ID, once the owner's computer
        // gave one), as the page's own `changeBody` does.
        const v1 = conv[0]!;
        if (!v1.task_id) return fail(msg.id, "bad_state");
        await commands.send({
          agent_key: agent.key,
          skill_id: v1.skill_id,
          mode: 1,
          caps: {},
          prompt: String(msg.note ?? "").trim(),
          attachments: [],
          follow_up_of: v1.local_id,
          card: { change_of: v1.task_id },
        });
      } else {
        await commands.cancel(last.local_id);
      }
    } catch (e) {
      fail(msg.id, codeOf(e));
    }
  }

  // A listener that comes after `stop` is removed at once; a read that fails says the agent is not reachable.
  const keep = (u: () => void) => (stopped ? u() : unlisten.push(u));
  const ready = (async () => {
    keep(await commands.onTaskUpdated((t) => void taskChanged(t).catch(() => {})));
    keep(await commands.onAgentsChanged(() => void readCards().catch(() => {})));
    await readCards();
  })().catch(() => {
    emit({ type: "presence", ownerName, reachable: false, sharingOn: false });
  });

  return {
    ready,
    send(msg: PageMsg) {
      if (stopped) return;
      void ready.then(async () => {
        switch (msg.type) {
          case "hello":
            return readCards();
          case "list_tasks":
            return listTasks();
          case "pass_card":
            return passCard(msg);
          case "answer":
          case "ask_change":
          case "take_back":
            return onTaskMsg(msg);
          default:
            return fail(msg.id, "bad_message");
        }
      }).catch(() => (msg.type === "pass_card" ? passFail : fail)(msg.id, "send_failed"));
    },
    subscribe(l: Listener) {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    stop() {
      stopped = true;
      for (const u of unlisten) u();
      listeners.clear();
    },
    /** The page's "Forget this browser" has no place in the app: Remove is the app's own (C53). */
    forget() {
      return Promise.resolve();
    },
  };
}
