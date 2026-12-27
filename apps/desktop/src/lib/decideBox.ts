// The decision box for one card (C47 part B, #1448): Dee's words, as Sam
// approved the drawing on 14 Dec (docs/dev/phase2d-note-part2.md § 2.7),
// and the three calls the box may make. The box is its own window, `decide`:
// it may call only `decide_card`, `decide_open_card` and `decide_close`, none
// of which names a card (Rust holds which card the box is for).

import { invoke } from "@tauri-apps/api/core";
import type { ApprovalKind, PartFrom } from "./types";

/** A file on the card, as Rust gives it: plain text. */
export interface CardFile {
  /** Its name, plain; empty when the friend gave none. */
  name: string;
  /** Its text as far as it can be shown; null when it is not text. */
  text: string | null;
  /** The connector counted hidden text in this file (its text, name or type); in its text it is named in the sentence (`hidden_files`), from the start. */
  hidden: boolean;
}

/** One part of the task's text, and who it is from. */
export interface Said {
  from: PartFrom;
  text: string;
}

/** What the box shows of one card (`card_box::CardText`). */
export interface CardText {
  /** The friend's name, plain; null when there is none. */
  name: string | null;
  /** The card's name (the owner's own skill); null for a card with no skill. */
  card: string | null;
  /** A new card, the friend's answer to the agent's question, or the agent's own request. */
  kind: ApprovalKind;
  /** What was said in the task before, each with who said it. */
  earlier: Said[];
  /** What the friend wrote in the message to decide, invisible characters marked. */
  wrote: string;
  /** What others than the friend put in that message (the agent's request), each with who. */
  asks: Said[];
  /** The connector's flag for a direct ask for the agent's instructions (#424), as its code. */
  extraction: string | null;
  files: CardFile[];
  /** The card's own text has hidden text, or a part can't be shown: the sentence speaks of "this card". */
  hidden: boolean;
  /** The files whose text has hidden text, by name: the sentence names them when the card's own text has none. */
  hidden_files: string[];
  /** The files the box can't show, named just before the sentence. */
  cant_show: string[];
  /** Everything on the card is shown: "Pass to my agent" can go through. */
  ready: boolean;
  /** Milliseconds left before the card goes back, worked out when the box read it; null when it never goes back by itself. */
  left_ms: number | null;
  /** The card changed since the box last read it. */
  changed: boolean;
}

/** The box's three calls. */
export interface DecideApi {
  decideCard(): Promise<CardText>;
  decideOpenCard(yes: boolean): Promise<string>;
  decideClose(): Promise<void>;
}

export const decideApi: DecideApi = {
  decideCard: () => invoke<CardText>("decide_card"),
  decideOpenCard: (yes: boolean) => invoke<string>("decide_open_card", { yes }),
  decideClose: () => invoke<void>("decide_close"),
};

/** Rust's code for a press within a second of the box opening: ignored, neither yes nor no. */
export const TOO_FAST = "too_fast";
/** Rust's code when the box holds no card for this press (one is already on its way). */
export const NO_CARD = "no_card";

/** Who passed the card, as the box's words name them. */
function who(name: string | null): string {
  return name ?? "your friend";
}

/** The box's words, Dee's. */
export const boxWords = {
  /** The window's title (Rust sets it with the same words, `card_box::title`). */
  title: (name: string | null) => (name === null ? "Your friend passed you a card" : `${name} passed you a card`),
  from: (name: string | null) => `From ${who(name)}`,
  /** A card with no skill of the owner's: the "Something else" card. */
  noSkill: "Something else",
  addedFile: "Added file: ",
  /** What a screen reader says of a file's name link; `name` as Rust gives it ("" for a file with no name). */
  fileShow: (name: string) => (name === "" ? "File with no name, show its text" : `${name}, show its text`),
  fileHide: (name: string) => (name === "" ? "File with no name, hide its text" : `${name}, hide its text`),
  /** A file with no name. */
  unnamedFile: "(no name)",
  /** The hidden-text sentence (Dee, 14 Dec): one sentence, for the card's own text or for the files'. */
  hidden: (card: CardText) => hiddenSentence(card),
  /** After a card changed under a press: gate (a) applies again. */
  lookAgain: "This card changed. Look again.",
  /** A "Pass to my agent" too late: the card went back. */
  tooLate: (name: string | null) => `Too late. This card went back to ${who(name)}.`,
  close: "Close",
  pass: "Pass to my agent",
  /** What a screen reader says of "Pass to my agent" while it is off. */
  passReadFirst: "Pass to my agent, read to the end first",
  /** In the footer while the end of the card has not been on screen. */
  moreBelow: "There's more below. Read to the end to pass it.",
  /** Before the hidden-text sentence: "Batonly can't show report.pdf." / "Batonly can't show 2 files: report.pdf, data.bin." */
  cantShow: (names: string[]) =>
    names.length === 1 ? `Batonly can't show ${names[0]}. ` : `Batonly can't show ${names.length} files: ${names.join(", ")}. `,
  decline: "Decline",
  /** The grey line, with the time left (Dee, 14 Dec): "If you don't answer within 3 hours, the card goes back to Maya." */
  backWithin: (name: string | null, leftMs: number) => `If you don't answer ${within(leftMs)}, the card goes back to ${who(name)}.`,
};

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

/**
 * The time left in Dee's steps (16 Dec; C89), always rounded down so the owner never thinks there is more time than
 * there is: 2 days or more "within N days"; 23 hours up to 2 days "within a day"; 2 up to 23 hours "within N hours"
 * (the highest is 22); 60 to 119 minutes "within an hour"; 2 to 59 minutes "within N minutes"; under 2 minutes
 * "within a minute". A card that has just arrived has a day left and reads "within a day".
 */
export function within(leftMs: number): string {
  const ms = Math.max(0, leftMs);
  if (ms >= 2 * DAY) return `within ${Math.floor(ms / DAY)} days`;
  if (ms >= 23 * HOUR) return "within a day";
  if (ms >= 2 * HOUR) return `within ${Math.floor(ms / HOUR)} hours`;
  if (ms >= HOUR) return "within an hour";
  if (ms >= 2 * MINUTE) return `within ${Math.floor(ms / MINUTE)} minutes`;
  return "within a minute";
}

/** The hidden-text sentence: the card's own text first, else the files whose text has hidden text, by name. */
function hiddenSentence(card: Pick<CardText, "hidden" | "hidden_files">): string {
  const files = card.hidden_files;
  const tail = "Decline this card unless you know why.";
  if (card.hidden || files.length === 0) return "This card has hidden text that you cannot see. Decline it unless you know why.";
  // Files with no name (Dee, 14 Dec): named as such, alone or all of them; "(no name)" in a list with named ones.
  if (files.every((n) => n === "")) {
    return files.length === 1
      ? `A file with no name has hidden text that you cannot see. ${tail}`
      : `${files.length} files with no name have hidden text that you cannot see. ${tail}`;
  }
  const shown = files.map((n) => (n === "" ? boxWords.unnamedFile : n));
  if (shown.length === 1) return `${shown[0]} has hidden text that you cannot see. ${tail}`;
  return `${shown.length} files have hidden text that you cannot see: ${shown.join(", ")}. ${tail}`;
}

/**
 * Words for a "Pass to my agent" the connector took but that ended the task at once. A Decline always ends the
 * task (`TASK_STATE_REJECTED`): that is what it does, so it has none.
 */
export function endedAtOnce(state: string, yes: boolean, name: string | null = null): string | null {
  if (!yes) return null;
  if (state === "TASK_STATE_REJECTED") return boxWords.tooLate(name);
  if (state === "TASK_STATE_CANCELED" || state === "TASK_STATE_FAILED")
    return `Passed, but the task ended at once (${state.replace("TASK_STATE_", "").toLowerCase()}).`;
  return null;
}
