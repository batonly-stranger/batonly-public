// Draws each screen that shows the owner's name, for tests/narrow.mjs to measure. Tests only.
import { mountList } from "/src/list/list-view.mjs";
import { createListState, screen, step } from "/src/list/list-model.mjs";
import { mountCard } from "/src/card/card-view.mjs";
import { mountPiece } from "/src/card/piece-view.mjs";
import { mountPass } from "/src/glove/pass-view.mjs";
import { mountHands } from "/src/hands/hands-view.mjs";

const root = document.getElementById("app");
const CARDS = {
  type: "cards",
  cards: [
    { id: "trip-plan", title: "Plan a trip", sentence: [{ text: "Plan a " }, { gap: "length", options: ["weekend", "week"], value: "weekend" }, { text: " trip." }] },
    { id: "summarise", title: "Summarise a document", sentence: [{ text: "Summarise this." }], allowsFile: true },
  ],
  somethingElse: true,
};

// The pieces of "Back with you" (#1791): Tess's loan result, short, and the same made long.
const SHORT_PIECE = "# Loan result\n\n- Amount: 10,000\n- Yearly rate: 6%\n- Term: 5 years (60 months)\n\n## Monthly payment: 193.33";
const LONG_PIECE = `${SHORT_PIECE}\n\n${Array.from({ length: 24 }, (_, i) => `Month ${i + 1}: 193.33 paid, ${(10000 - 160 * (i + 1)).toLocaleString("en")} left.`).join("\n\n")}\n\nThe last line of the piece.`;
const done = (text) => ({ id: "t1", cardId: "trip-plan", hand: "friend", state: "done", versions: [{ n: 1, title: null, text, tookSeconds: 60, webPages: 0 }] });

window.draw = (which, ownerName) => {
  root.replaceChildren();
  const cards = { ...CARDS, ownerName };
  if (which === "list" || which === "list-off" || which === "forget" || which === "off" || which === "connecting" || which === "list-paused") {
    const view = mountList(root, { onOpen() {}, onForget: () => new Promise(() => {}) });
    let s = createListState({ ownerName });
    if (which !== "off" && which !== "connecting") s = step(s, cards);
    const on = which === "list" || which === "list-paused";
    // "connecting": the joining line (C96), before anything has come back.
    if (which !== "connecting") s = step(s, { type: "presence", reachable: on, sharingOn: true, paused: which === "list-paused", ownerName });
    view.draw(screen(s), s.ownerName);
    if (which === "forget") root.querySelector(".forget-link").click();
  } else if (which === "card") {
    mountCard(root, CARDS.cards[1], { ownerName, newId: () => "t1" });
  } else if (which === "piece") {
    mountPiece(root, { id: "t1", versions: [{ n: 1, title: "Your summary", text: "Day 1.", tookSeconds: 180, webPages: 2 }, { n: 2, title: "Your summary", text: "Day 2.", tookSeconds: 180, webPages: 2 }] }, { ownerName });
  } else if (which.startsWith("hands-")) {
    // The table of the six moments (C36), each with a long name: the card in hand with the terms line, the owner's
    // hand, the agent off, declined, one question.
    const TASKS = {
      "hands-first": null,
      "hands-owner": { id: "t1", cardId: "trip-plan", hand: "owner", state: "awaiting_owner", versions: [] },
      "hands-off": { id: "t1", cardId: "trip-plan", hand: "friend", state: "waiting", reason: "owner_off", versions: [] },
      "hands-declined": { id: "t1", cardId: "trip-plan", hand: "friend", state: "not_done", cause: { code: "declined" }, versions: [] },
      "hands-question": { id: "t1", cardId: "trip-plan", hand: "friend", state: "question", question: "Which dates?", versions: [] },
      // Back with you, the piece read on the table (C37 on a phone, #1791): a short piece and a long one.
      "hands-done": done(SHORT_PIECE),
      "hands-done-long": done(LONG_PIECE),
    };
    window.hands = mountHands(root, { card: CARDS.cards[0], task: TASKS[which], ownerName, send() {}, newId: () => "t2" });
  } else if (which === "pass-agent" || which === "pass-owner") {
    mountPass(root, { ownerName, other: which === "pass-agent" ? "agent" : "owner" });
  }
};
window.ready = true;
