// "Use a friend's agent" (C53, #1454; Should line, 17 Dec): a pass with no answer from the app goes back into the
// friend's hand after NO_ANSWER_MS with Dee's slip and "Pass it again" (the card table, hands-view.mjs
// `noAnswerAfterMs`). "Pass it again" passes the same card, the same ID, so the owner never gets two cards (Petra):
// `onePassPerCard` lets one `send_task` go for a card ID while it has not answered, and none once it went.

import type { PageChannel } from "./friendPage";

/**
 * How long a pass waits for the app's answer before the card says it got none: 90 s, longer than the limits
 * `send_task` has of its own (batonly-client `relay_backend.rs`: 20 s for the backend's worker to take the call,
 * `CALL_TIMEOUT`, then 60 s for a send that mints a key, `MINT_TIMEOUT`). Some waits have no limit (the billing turn,
 * a call the worker took), so the slip can show on a pass that still goes: its late answer takes the card on.
 */
export const NO_ANSWER_MS = 90_000;

/**
 * `channel`, with at most one `send_task` per card ID: a `pass_card` whose ID was passed and not answered yet is not
 * sent again (its answer, when it comes, is the answer to both), and one whose ID already went asks for the cards
 * again (`list_tasks`) in place of a second card. An ID the app refused (`error`) may be passed again: nothing went.
 */
export function onePassPerCard(channel: PageChannel): PageChannel {
  const waiting = new Set<string>();
  const went = new Set<string>();
  const unsubscribe = channel.subscribe((msg) => {
    if (msg.type === "task") {
      const id = (msg.task as { id?: unknown } | undefined)?.id;
      if (typeof id === "string" && waiting.delete(id)) went.add(id);
    } else if (msg.type === "error" && typeof msg.replyTo === "string") {
      waiting.delete(msg.replyTo);
    }
  });
  return {
    send(msg) {
      if (msg.type === "pass_card" && typeof msg.id === "string") {
        if (waiting.has(msg.id)) return;
        if (went.has(msg.id)) return channel.send({ type: "list_tasks" });
        waiting.add(msg.id);
      }
      channel.send(msg);
    },
    subscribe: (l) => channel.subscribe(l),
    stop() {
      unsubscribe();
      channel.stop();
    },
  };
}
