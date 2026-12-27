// B's approval window: what it shows of a request, and every sentence it
// says. The connector sends codes (the kind of approval, each part, what
// of a file is shown, the markers, why an approval was refused); the words
// are written here. Tested in approval.test.ts.

import {
  bytes,
  collapsedTotals,
  collapsedWords,
  firstRows,
  FOLD_ROWS,
  isUnusual,
  confirmRefusal,
  layOut,
  NOT_CONFIRMED,
  plainLine,
  PREVIEW_ROWS,
  revealHidden,
  shownName,
  type LaidOut,
} from "./format";
import type {
  ApprovalKind,
  ApprovalPart,
  ApprovalView,
  CollapsedRun,
  FileContents,
  IpcError,
  PartFrom,
  UnseenRef,
} from "./types";

/** A file part as the window shows it. */
export interface ShownFile {
  /** Its name, whole, with nothing invisible; null when the other side gave none. */
  name: string | null;
  /** Its media type, the same way. */
  mediaType: string | null;
  /** Its size in bytes, when known. */
  totalBytes: number | null;
  /** Bytes of it shown as text. */
  shownBytes: number;
  contents: FileContents;
  /** A text file whose text is not there, or a contents code this app doesn't know: not shown, whatever the connector says. */
  incomplete: boolean;
}

/** One part of a message as the window shows it. */
export interface ShownPart {
  /** Its place in its message, from 1, and how many parts the message has. */
  index: number;
  of: number;
  type: "text" | "data" | "file";
  /** Who it is from; null when the connector didn't say (the request is then `broken`). */
  from: PartFrom | null;
  file: ShownFile | null;
  /** Its text laid out; null when there is none to show (a file whose contents aren't shown). */
  body: LaidOut | null;
  /** Before a long request is opened: whether the part is shown at all, and how much of its text. */
  inPreview: boolean;
  preview: string;
}

/**
 * One message of a request. `context`: an earlier message shown with it
 * (the other person's, or the agent's question); `message`: the one the
 * decision is about.
 */
export interface ShownMessage {
  role: "context" | "message";
  /** Its place among the messages shown, from 0. */
  index: number;
  /** Who wrote an earlier message; null for the message itself, or when the connector didn't say (`broken`). */
  from: PartFrom | null;
  /** The agent's question an answer replies to: the last earlier message from the agent, before an answer (desktop-NEW-2). */
  question: boolean;
  parts: ShownPart[];
  inPreview: boolean;
}

/** A part whose contents reach the agent without being shown in full, as the connector lists it. */
export interface UnseenPart {
  /** "part 2 of 3 in this message". */
  where: string;
  reason: UnseenRef["reason"];
  /**
   * The file it is, when the part the connector names is a file with
   * that very reason; null when it isn't (then nothing is said about it
   * but its place).
   */
  file: { name: string; shownBytes: number; totalBytes: number | null; missing: number | null } | null;
}

/** A request as the approval window shows it (`approvalRequest`). */
export interface ShownRequest {
  kind: ApprovalKind;
  messages: ShownMessage[];
  /**
   * Everything the window draws of the request, in order, as one text:
   * what "opened in full" and "measured to fit" are remembered for.
   */
  text: string;
  /** Lines and characters of the texts as the agent gets them. */
  lines: number;
  chars: number;
  /** Rows the whole request takes, at least. */
  rows: number;
  /** More than `FOLD_ROWS` rows: shown in full only once opened. */
  long: boolean;
  /** Rows not shown before it is opened. */
  moreRows: number;
  /** Parts not shown at all before it is opened. */
  moreParts: number;
  /** Invisible characters shown escaped. */
  hidden: number;
  /** Kept joiners, selectors and soft hyphens, and whether there are more than ordinary text needs. */
  unusual: number;
  manyUnusual: boolean;
  /** Every marker in the request, as one count per kind. */
  collapsed: CollapsedRun[];
  /** The parts the connector lists as not shown in full: approving them is its own, explicit step. */
  unseen: UnseenPart[];
  /**
   * The view is not one this app can show as the contract has it (a part
   * or an earlier message doesn't say who it is from): nothing of it is
   * drawn, and it can't be approved.
   */
  broken: boolean;
  /**
   * Everything the approval covers is shown: the connector says so, and
   * the parts bear it out (no file of the message still loading, not
   * loaded, cut short or without its text). Not otherwise.
   */
  ready: boolean;
  /** A text file of the message is shown only in part. */
  cut: boolean;
  /** The message the decision is about has nothing in it: there is nothing to approve. */
  nothing: boolean;
  /** Part of it can't be shown: the connector says so (whether or not it said which), or a part shows it. */
  unseenAsked: boolean;
  /** Files whose contents are still loading, and those that couldn't be loaded (by name, one plain line). */
  loading: boolean;
  failed: string[];
}

// The contents code a file has when it is unseen for a reason.
const CONTENTS_OF: Record<UnseenRef["reason"], FileContents> = {
  truncated: "text_truncated",
  binary: "binary",
  unavailable: "unavailable",
};

/**
 * What the approval window shows of a request, from the connector's view:
 * each part of each message under its own heading, files with their name,
 * media type, size and contents. The connector already shows invisible
 * characters escaped and long runs as markers; every string is escaped and
 * laid out again here (`revealHidden`, `layOut`), so nothing invisible or
 * out of sight reaches the page whatever the connector sent. The counts
 * take both sides' findings.
 */
export function approvalRequest(a: ApprovalView): ShownRequest {
  let hidden = 0;
  let unusual = 0;
  let ivs = 0;
  let visible = 0;
  const local: CollapsedRun[] = [];
  const theirs: CollapsedRun[] = [];
  // One of the other side's strings: escaped, counted, laid out.
  const shown = (s: string): LaidOut => {
    const r = revealHidden(s);
    hidden += r.hidden;
    unusual += r.unusual;
    ivs += r.ivs;
    visible += r.visible;
    const laid = layOut(r.text);
    local.push(...laid.collapsed);
    return laid;
  };
  const partOf = (p: ApprovalPart, i: number, n: number): ShownPart => {
    theirs.push(...(p.collapsed ?? []));
    const base = { index: i + 1, of: n, from: known(p.from), inPreview: true, preview: "" };
    if (p.type === "text") return { ...base, type: "text", file: null, body: shown(p.text) };
    if (p.type === "data") return { ...base, type: "data", file: null, body: shown(p.json) };
    const hasText = (p.contents === "text" || p.contents === "text_truncated") && typeof p.text === "string";
    const knownCode = ["text", "text_truncated", "binary", "loading", "unavailable"].includes(p.contents);
    return {
      ...base,
      type: "file",
      file: {
        name: p.name ? shown(p.name).text : null,
        mediaType: p.media_type ? shown(p.media_type).text : null,
        totalBytes: typeof p.total_bytes === "number" ? p.total_bytes : null,
        shownBytes: p.shown_bytes ?? 0,
        contents: p.contents,
        incomplete: !knownCode || (p.contents === "text" && !hasText),
      },
      body: hasText ? shown(p.text ?? "") : null,
    };
  };
  const messages: ShownMessage[] = [];
  const message = (role: ShownMessage["role"], from: PartFrom | null, parts: ApprovalPart[]) => {
    const list = Array.isArray(parts) ? parts : [];
    messages.push({
      role,
      index: messages.length,
      from,
      question: false,
      parts: list.map((p, i) => partOf(p, i, list.length)),
      inPreview: true,
    });
  };
  // The earlier messages, in order, then the one the decision is about.
  const context = Array.isArray(a.context) ? a.context : [];
  for (const c of context) message("context", known(c.from), c.parts);
  if (isAnswer(a.kind)) {
    const asked = [...messages].reverse().find((m) => m.from === "agent");
    if (asked) asked.question = true;
  }
  message("message", null, a.parts ?? []);

  // Rows: each message's heading (when there are two), each part's
  // heading and file line, and the rows of its text.
  const headed = messages.length > 1;
  const headRows = (p: ShownPart) =>
    (partHeading(p) !== null ? 1 : 0) + (p.file ? (p.file.contents === "text" ? 1 : 2) : 0);
  let rows = 0;
  let lines = 0;
  let chars = 0;
  for (const m of messages) {
    if (headed) rows += 1;
    for (const p of m.parts) {
      rows += headRows(p) + (p.body?.rows ?? 0);
      lines += p.body?.lines ?? 0;
      chars += p.body?.chars ?? 0;
    }
  }
  const long = rows > FOLD_ROWS;
  let used = 0;
  let moreParts = 0;
  if (long) {
    for (const m of messages) {
      m.inPreview = used < PREVIEW_ROWS;
      if (headed && m.inPreview) used += 1;
      for (const p of m.parts) {
        p.inPreview = used < PREVIEW_ROWS;
        if (!p.inPreview) {
          moreParts += 1;
          continue;
        }
        used += headRows(p);
        if (p.body && used < PREVIEW_ROWS) {
          const first = firstRows(p.body.text, PREVIEW_ROWS - used);
          p.preview = first.text;
          used += first.used;
        }
      }
    }
  }

  const all = messages.flatMap((m) => m.parts);
  // The connector's list, as it is: each entry by its place among the
  // message's parts. It is named as a file only when that part is a file
  // with that very reason.
  const mine = messages[messages.length - 1]?.parts ?? [];
  const listed: UnseenRef[] = Array.isArray(a.unseen) ? a.unseen : [];
  const entry = (p: ShownPart | undefined, reason: UnseenRef["reason"]): UnseenPart => {
    const f = p?.file && p.file.contents === CONTENTS_OF[reason] ? p.file : null;
    return {
      where: p ? `part ${p.index} of ${p.of} in this message` : "a part of this message the connector named",
      reason,
      file: f && {
        name: shownName(f.name, "an unnamed file"),
        shownBytes: f.shownBytes,
        totalBytes: f.totalBytes,
        missing: f.totalBytes === null ? null : Math.max(0, f.totalBytes - f.shownBytes),
      },
    };
  };
  // `part` counts from 0; the window's "part i of n" from 1.
  const unseen: UnseenPart[] = listed.map((u) => entry(Number.isInteger(u.part) ? mine[u.part] : undefined, u.reason));
  // And what the parts themselves show, should the list leave it out: a
  // file of the message that is not text is unseen whether listed or not.
  const named = new Set(listed.map((u) => u.part));
  let unlisted = 0;
  mine.forEach((p, i) => {
    if (p.file?.contents === "binary" && !named.has(i)) {
      unseen.push(entry(p, "binary"));
      unlisted += 1;
    }
  });
  // A file of the message not shown whole, whatever `ready` says.
  const notShown = mine.some(
    (p) =>
      p.file !== null &&
      (p.file.incomplete || ["loading", "unavailable", "text_truncated"].includes(p.file.contents)),
  );
  const text = messages
    .map((m) =>
      [
        headed ? `⟨${m.role === "context" ? `message ${m.index + 1} from ${m.from ?? "?"}` : "message"}⟩` : null,
        ...m.parts.flatMap((p) => [
          p.of > 1 || p.from ? `⟨part ${p.index} of ${p.of}${p.from ? ` from ${p.from}` : ""}⟩` : null,
          p.file ? `[file] ${p.file.name ?? ""} (${p.file.mediaType ?? ""}, ${p.file.totalBytes ?? "?"}) ${p.file.contents}` : null,
          p.type === "data" ? `[data] ${p.body?.text ?? ""}` : (p.body?.text ?? null),
        ]),
      ]
        .filter((l) => l !== null)
        .join("\n"),
    )
    .join("\n");
  return {
    kind: a.kind,
    messages,
    text,
    lines,
    chars,
    rows,
    long,
    moreRows: long ? Math.max(1, rows - used) : 0,
    moreParts,
    hidden: (a.hidden ?? 0) + hidden,
    unusual: Math.max(a.unusual ?? 0, unusual),
    manyUnusual: a.many_unusual === true || isUnusual({ unusual, ivs, visible }),
    collapsed: collapsedTotals([...theirs, ...local]),
    unseen,
    broken: all.some((p) => p.from === null) || messages.some((m) => m.role === "context" && m.from === null),
    ready: a.ready === true && !notShown,
    cut: mine.some((p) => p.file?.contents === "text_truncated"),
    nothing: mine.length === 0,
    // Anything but an empty list (a connector that only says "yes" included), or a part that shows it.
    unseenAsked: (Array.isArray(a.unseen) ? a.unseen.length > 0 : Boolean(a.unseen)) || unlisted > 0,
    loading: mine.some((p) => p.file?.contents === "loading"),
    failed: mine.filter((p) => p.file?.contents === "unavailable").map((p) => shownName(p.file?.name, "a file")),
  };
}

const plural = (n: number, one: string, many: string = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// Who something is from, if it is a word this app knows.
function known(from: unknown): PartFrom | null {
  return from === "requester" || from === "agent" || from === "runtime" ? from : null;
}

// ---------------------------------------------------------------- words --

/** The words for one kind of approval. `{name}` is who asked; the window puts the name in. */
export interface KindWords {
  /** What B is asked about, around the name: `before` + name + `after`. */
  before: string;
  after: string;
  /** What approving means, when it needs saying. */
  note: string | null;
  /** The one press; the system dialog that follows asks in the backend's words (AD-09). */
  approve: string;
  /** What came of it. */
  approved: string;
  declined: string;
}

const KIND: Record<ApprovalKind, KindWords> = {
  task_start: {
    before: "",
    after: "’s new task",
    note: null,
    approve: "Approve and run…",
    approved: "Approved: the task is running.",
    declined: "Declined: the task was refused.",
  },
  answer: {
    before: "",
    after: "’s answer to your agent's question",
    note: "Your agent asked a question in a task you approved. It gets this answer only if you approve it.",
    approve: "Approve the answer…",
    approved: "Approved: your agent has the answer.",
    declined: "Declined: your agent didn't get the answer, and the task was stopped.",
  },
  answer_unapproved_task: {
    before: "",
    after: "’s answer to your agent's question",
    note: "This task started without your approval: its skill didn't ask you then. Your agent asked a question in it, and gets this answer only if you approve it. What was said in the task so far is shown first.",
    approve: "Approve the answer…",
    approved: "Approved: your agent has the answer.",
    declined: "Declined: your agent didn't get the answer, and the task was stopped.",
  },
  agent_action: {
    before: "Your agent asks for your OK to go on with ",
    after: "’s task",
    note: "Your agent stopped in the middle of this task and asks before it goes on. What was said in the task so far is shown first, then what it asks.",
    approve: "Approve and go on…",
    approved: "Approved: the task goes on.",
    declined: "Declined: the task was stopped.",
  },
};

/** The words for a kind of approval; an unknown kind reads as a new task (the most careful wording). */
export function kindWords(kind: ApprovalKind): KindWords {
  return KIND[kind] ?? KIND.task_start;
}

/**
 * The heading over a message when a request shows more than one, in
 * words around the other person's name (`before` + name + `after`; no
 * name when `named` is false): an earlier message by who wrote it, the
 * message the decision is about by the kind of approval.
 */
export function messageHeading(
  m: Pick<ShownMessage, "role" | "from"> & { question?: boolean },
  kind: ApprovalKind,
): { before: string; named: boolean; after: string } {
  if (m.role === "context") {
    if (m.from === "requester") return { before: "Earlier: ", named: true, after: "’s message" };
    // The question an answer replies to (desktop-NEW-2).
    if (m.question) return { before: "Your agent asked", named: false, after: "" };
    return { before: "Earlier: your agent's question", named: false, after: "" };
  }
  if (kind === "agent_action") return { before: "What your agent asks to do", named: false, after: "" };
  if (kind === "answer" || kind === "answer_unapproved_task") {
    return { before: "The answer you are asked to approve", named: false, after: "" };
  }
  return { before: "The message you are asked to approve", named: false, after: "" };
}

/** Over an answer that came without the question it answers (from an older connector). */
export const NO_QUESTION = "The question this answers isn't shown. Check the task before approving.";

/** The kinds of approval that are an answer to the agent's question. */
const isAnswer = (kind: ApprovalKind) => kind === "answer" || kind === "answer_unapproved_task";

/**
 * Whether `a` is an answer shown without the question it answers: an
 * answer's view ends its earlier messages with the agent's question
 * (desktop-NEW-2); one from an older connector may have none from the agent.
 */
export function questionMissing(a: Pick<ApprovalView, "kind" | "context">): boolean {
  return isAnswer(a.kind) && !(Array.isArray(a.context) && a.context.some((c) => c?.from === "agent"));
}

/** In place of a message that has no parts. */
export function emptyMessage(m: Pick<ShownMessage, "role">, kind: ApprovalKind): string {
  return m.role === "message" && kind === "agent_action" ? "(Your agent didn't say what it wants to do.)" : "(nothing in it)";
}

/** Why a request whose message has nothing in it can't be approved. */
export function nothingLine(kind: ApprovalKind): string {
  return kind === "agent_action"
    ? "Your agent didn't say what it wants to do. Decline, or ask it."
    : "There is nothing in this request to approve. You can decline it.";
}

/** Who a part is from, in words around the other person's name: `before` + name + `after` (no name when `named` is false). */
export function fromWords(from: PartFrom): { before: string; named: boolean; after: string } {
  switch (from) {
    case "requester":
      return { before: "", named: true, after: " wrote" };
    case "agent":
      return { before: "Your agent asked", named: false, after: "" };
    case "runtime":
      return { before: "Your agent wants to…", named: false, after: "" };
  }
}

/**
 * "Part 2 of 3 · text", for a message of more than one part; empty for a
 * message's only part. Who it is from follows it in the window
 * (`fromWords`). Null only for a part that doesn't say who it is from,
 * which is never drawn.
 */
export function partHeading(p: Pick<ShownPart, "index" | "of" | "type" | "from">): string | null {
  // The only part of a message: just who it is from.
  if (p.of <= 1) return p.from ? "" : null;
  const what = p.type === "text" ? "text" : p.type === "data" ? "data" : "file";
  return `Part ${p.index} of ${p.of} · ${what}`;
}

/** A file's line: its type and size ("text/plain · 3 KB"); the name stands before it. */
export function fileFacts(f: ShownFile): string {
  return [f.mediaType ?? "no type given", f.totalBytes === null ? "size unknown" : bytes(f.totalBytes)].join(" · ");
}

/**
 * What the window says about a file's contents, by code; null when all of
 * it is shown. `waited`: the request waits for its files (it is not
 * ready); a file still "loading" in a request that is ready is one whose
 * contents are not loaded for this view.
 */
export function contentsNote(f: ShownFile, waited: boolean = true): string | null {
  const of = f.totalBytes === null ? "" : ` of ${bytes(f.totalBytes)}`;
  switch (f.contents) {
    case "text":
      return null;
    case "text_truncated":
      return `Only the first ${bytes(f.shownBytes)}${of} is shown below. Your agent gets the whole file.`;
    case "binary":
      return "Not text, so its contents can't be shown here. Your agent gets the whole file.";
    case "loading":
      return waited ? "Loading its contents…" : "Its contents aren't shown here.";
    case "unavailable":
      return "Couldn't load its contents. Retrying…";
    default:
      return "Its contents aren't shown here.";
  }
}

/** The line that always says how much there is. */
export function sizeLine(r: ShownRequest, files: number): string {
  return `The whole request: ${plural(r.lines, "line")} · ${plural(r.chars, "character")} · ${plural(files, "attached file")} · ${plural(r.hidden, "invisible character")}`;
}

/** The note about markers, worded from their codes; null when there are none. */
export function markersNote(runs: CollapsedRun[]): string | null {
  if (runs.length === 0) return null;
  const marks = runs.some((r) => r.kind === "marks");
  return `This request has long runs of empty space${marks ? " or stacked marks" : ""}, shown below as ⟨…⟩ markers: ${runs
    .map(collapsedWords)
    .join(", ")}. Padding like this can push part of a request out of sight: read to the end.`;
}

/** What is not shown before a long request is opened. */
export function moreLine(r: ShownRequest, drawnTaller: boolean): string {
  if (!r.long) {
    return drawnTaller
      ? "Not everything is shown: this request is drawn taller than the box above."
      : "Not everything is shown.";
  }
  const parts = r.moreParts > 0 ? `, ${plural(r.moreParts, "part")} of them not started` : "";
  return `Not everything is shown: at least ${plural(r.moreRows, "more row")} below${parts}.`;
}

/** After the connector refused an approval because files weren't shown yet, until the request comes again. */
export const FILES_WAIT = "Loading files… You can approve once all of them are shown. You can decline now.";

/** Why a request that is not `ready` can't be approved yet. */
export function notReadyLine(r: ShownRequest): string {
  // A file that couldn't be loaded blocks the approval: it is named.
  const [first] = r.failed;
  if (first !== undefined) {
    const what = r.failed.length === 1 ? first : plural(r.failed.length, "file");
    return `Couldn't load ${what}. Retrying… You can't approve until it is shown. You can decline now.`;
  }
  if (!r.loading && r.cut) {
    return "A file is too long to show in full, so this can't be approved here. You can decline it.";
  }
  return "Loading files… You can approve once all of them are shown. You can decline now.";
}

const WHY: Record<UnseenRef["reason"], string> = {
  binary: "not text",
  unavailable: "couldn't be loaded",
  truncated: "too long to show in full",
};

/** One unseen part in the list of the second step: where it is and how much of it was shown. */
export function unseenLine(u: UnseenPart): string {
  const why = WHY[u.reason] ?? "can't be shown";
  if (u.file === null) return `A file (${u.where}): ${why}`;
  const f = u.file;
  const shown =
    f.totalBytes === null ? `${bytes(f.shownBytes)} shown, size unknown` : `${bytes(f.shownBytes)} of ${bytes(f.totalBytes)} shown`;
  return `${f.name} (${u.where}): ${shown} · ${why}`;
}

/** Over the list of what can't be shown, on a request that has any. */
export const UNSEEN_HEAD = "Your agent gets these in full, but you can't see all of them here:";

/**
 * The button of a request with content that can't be shown, the only one that approves it:
 * it names what is not shown and how much ("Approve without seeing the
 * rest of report.pdf (1.2 MB not shown)").
 */
export function unseenConfirm(unseen: UnseenPart[]): string {
  if (unseen.length === 0) return "Approve without seeing everything";
  const sizes = unseen.map((u) => u.file?.missing ?? null);
  const total = sizes.every((n) => n !== null) ? sizes.reduce<number>((n, m) => n + (m ?? 0), 0) : null;
  const not = total === null ? "" : ` (${bytes(total)} not shown)`;
  const [u] = unseen;
  if (unseen.length === 1 && u) {
    if (u.file === null) return "Approve without seeing everything";
    return `Approve without seeing ${u.file.shownBytes > 0 ? "the rest of " : ""}${u.file.name}${not}`;
  }
  return `Approve without seeing ${unseen.length} files${not}`;
}

/**
 * The way on in the approvals window's not-running notice where the app has no "Turn sharing on" (Linux, or a backend
 * other than the relay: not `canShareFromHere`). Sharing was started outside the app there, so it is said plainly,
 * naming no control and no command (#1315, #1326). With the button, the notice says nothing more.
 */
export const START_SHARING = "Start sharing on this computer again.";
/** The approvals window's line while the connector isn't running; its button, or `START_SHARING`, says the way on. */
export const NOT_RUNNING_LINE = "Sharing isn't running on this computer, so decisions can't take effect now.";
/** That button. */
export const TURN_ON_BUTTON = "Turn sharing on";

/** A decision queued while the connector was stopped, once it runs again (#1326 r2). */
export const QUEUED_RUNNING_AGAIN = "The connector is running again. Check this request to see whether your decision took effect.";
/**
 * After a pause, the way on is the window's own "Resume sharing" (`connector_resume`, its system question), #1326. The
 * row's words say what happened (past tense, true after a resume too); the button alone says the way on. `button` and
 * `working` are the button's label; `done`, `declined` and `failed` the line after it (`resumeAnswer`), shown only
 * while the connector state it is about still holds (`windowLines` in approvalsWindow.ts). `done` is the connector's own
 * answer; `declined` and `failed` say only what happened in this window, never that sharing is or stays paused: the
 * window can't see the paused state (`ApprovalsState` doesn't carry it), and it may have been resumed elsewhere.
 */
export const RESUME_WORDS = {
  button: "Resume sharing",
  working: "Resuming…",
  done: "Sharing is on again. The other person can send their request again.",
  // Only what happened here: the window can't see the paused state, and sharing may have been resumed elsewhere.
  declined: "You chose not to resume sharing from here.",
  failed: "Resuming sharing from this window didn't work. Press “Resume sharing” to try again. If it keeps happening, copy the details for whoever helps you.",
} as const;
/** The answer to "Resume sharing" (`e`: its refusal, or null): `not_confirmed` is a no in the system question. */
export function resumeAnswer(e: unknown | null): "done" | "declined" | "failed" {
  if (e === null) return "done";
  return asRefusal(e).code === "not_confirmed" ? "declined" : "failed";
}

/** The words of a text with `code` spans, so a window can set a command apart instead of showing the backticks. */
export function codeSpans(text: string): { text: string; code: boolean }[] {
  return text
    .split("`")
    .map((t, i) => ({ text: t, code: i % 2 === 1 }))
    .filter((p) => p.text !== "");
}

/** What the window does about a refusal. */
export type RefusalAction =
  /** The request is not what was read: show it anew, and wait for the new one. */
  | "look_again"
  /** Files are still loading: wait. */
  | "wait"
  /** Part of it can't be shown: offer the second step. */
  | "acknowledge"
  /** This app is older than the connector. */
  | "update"
  /** It no longer waits. */
  | "gone"
  | "none";

/** A decision's failure as a code: the Rust side's `{code, params}`, or `unknown`. */
export function asRefusal(e: unknown): IpcError {
  if (typeof e === "object" && e !== null && typeof (e as IpcError).code === "string") {
    const params = (e as IpcError).params;
    return { code: (e as IpcError).code, params: typeof params === "object" && params !== null ? params : {} };
  }
  return { code: "unknown", params: typeof e === "string" ? { message: e } : {} };
}

/** A refusal in words, and what the window does about it. */
export function refusalWords(e: IpcError): { text: string; action: RefusalAction; ended?: true } {
  switch (e.code) {
    case "view_changed":
      return { text: "This request changed while you were reading. Look again.", action: "look_again" };
    case "files_not_shown":
      return {
        text: "Batonly is still loading this request's files. You can approve once all of them are shown.",
        action: "wait",
      };
    case "unseen_not_acknowledged":
      return {
        text: "Part of this request can't be shown to you. If you approve it anyway, say so with the button below.",
        action: "acknowledge",
      };
    case "view_required":
      return {
        text: "This request can't be approved here: this app is older than the connector, so they are different versions. Update Batonly, then try again. You can still decline.",
        action: "update",
      };
    case "sharing_paused":
      return {
        text: "Sharing was paused on this computer, so this request was canceled, not approved. The other person can send it again once sharing is back on.",
        action: "gone",
        ended: true,
      };
    case "not_awaiting_approval":
    case "wrong_state":
    case "unknown_task":
      return {
        text: "No longer waiting: it was withdrawn, answered somewhere else, or its deadline passed.",
        action: "gone",
      };
    case "not_confirmed":
    case "confirm_too_fast":
    case "dialog_open":
    case "confirm_wait":
    case "confirm_timed_out":
      return { text: confirmRefusal(e.code) ?? NOT_CONFIRMED, action: "none" };
    case "lapsed":
      return {
        text: "The connector took too long to get to this, so nothing changed. Try again.",
        action: "none",
      };
    case "command_failed":
      return {
        text: "The connector failed while acting on this. Try again. If it keeps happening, tell us with Send feedback in Settings.",
        action: "none",
      };
    case "unknown_command":
      return {
        text: "The connector is older than this app and doesn't know this action. Update the connector, then start it again.",
        action: "update",
      };
    case "runtime_not_ready":
      return {
        text: "The agent isn't ready to run this yet. Try again in a moment.",
        action: "none",
      };
    case "revocation_in_progress":
      return {
        text: "Sharing with this person is being stopped, so nothing can be approved for them.",
        action: "none",
      };
    case "peer_unverified":
      return {
        text: "The safety words for this person need a re-check, so this request was canceled and nothing ran. Re-check the safety words in Devices. They can then send it again.",
        action: "gone",
        ended: true,
      };
    case "peer_key_unusable":
      return {
        text: "Batonly can't send results to this person's device, so this request was canceled and nothing ran. Pair with them again; they can then send it again.",
        action: "gone",
        ended: true,
      };
    case "provider_rotating":
      return {
        text: "This computer is changing its own key, so this request was canceled. The other person can send it again afterwards.",
        action: "gone",
        ended: true,
      };
    case "queue_full":
      return { text: "The connector is busy. Try again in a moment.", action: "none" };
    case "unknown_grant":
      return { text: "This agent is no longer shared with this person, so this request has ended.", action: "gone", ended: true };
    case "store_error":
    case "audit_error":
      // The state change is committed before the audit write and the final read: it may have taken effect.
      return {
        text: "The connector hit a problem while recording this decision, so it may or may not have taken effect. If the request is still listed here, try again.",
        action: "none",
      };
    case "grant_error":
      return {
        text: "The connector couldn't read or apply this decision, so it may or may not have taken effect. If the request is still listed here, try again.",
        action: "none",
      };
    case "failed":
    case "command_queue":
      return { text: "The connector couldn't save this decision, so nothing changed. Try again.", action: "none" };
    case "no_connector":
      return { text: "No connector is set up on this computer, so there is nothing to approve here.", action: "none" };
    case "connector_not_running":
      return {
        // The way on is said once, by the window's not-running notice above the rows (#1326 r4).
        text: "The connector isn't running, so it can't act on this now.",
        action: "none",
      };
    case "queued_not_running":
      return {
        // Promises nothing: a queued approval lapses after five minutes in the queue, a revoke supersedes it, and a
        // request past its deadline or withdrawn is no longer waiting (#1326 r6). The row stays, shown or marked gone.
        text: "The connector isn't running, so your decision hasn't taken effect yet. When it runs again, check this request: you may need to decide again.",
        action: "none",
      };
    case "queued_starting":
      return {
        // Queued lines promise no result, here too: a queued approval lapses after five minutes (#1326 r6).
        text: "The connector is still starting, so your decision hasn't taken effect yet. Check this request once it is ready: you may need to decide again.",
        action: "none",
      };
    case "queued_waiting":
      return {
        text: "Your decision is waiting: the connector is busy. Check this request in a moment: you may need to decide again.",
        action: "none",
      };
    case "queued_running":
      return { text: "The connector is acting on your decision now. Check this request in a moment to see whether it took effect.", action: "none" };
    default: {
      // The connector's own line (this computer's, not the other person's), plain and short.
      const said = typeof e.params.message === "string" ? plainLine(e.params.message, 200) : "";
      return { text: said ? `The connector couldn't do this: ${said}` : "The connector couldn't do this.", action: "none" };
    }
  }
}

/** Shown on a row whose request became another one while the window was open. */
export const CHANGED_NOTE = "This request changed while you were reading. Look again.";
/** A view this app can't show as the contract has it: nothing of it is drawn, and it can't be approved. */
export const BROKEN = "This request couldn't be shown. Update Batonly. You can still decline.";
/** While a refused view is still the one on screen. */
export const WAITING_FOR_NEW = "Getting the request as it is now…";
/** A connector that names no view (older than this app can approve for). */
export const NO_VIEW = "Update Batonly: this request can't be approved from this version of the app. You can still decline.";

/**
 * A's side, on a task whose `context_restarted` is set: the other
 * person's agent started a fresh conversation for it
 * (task-lifecycle.md § Auth-required).
 */
export function freshStartHint(peer: string): string {
  return `The agent shared by ${peer} started fresh for this task. It doesn't remember the earlier messages in this conversation, because they ran without approval from ${peer}. Say again anything it needs to know.`;
}
