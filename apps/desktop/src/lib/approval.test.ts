import { describe, expect, it } from "vitest";
import {
  approvalRequest,
  asRefusal,
  contentsNote,
  emptyMessage,
  fileFacts,
  freshStartHint,
  fromWords,
  NOT_RUNNING_LINE,
  kindWords,
  markersNote,
  messageHeading,
  NO_QUESTION,
  moreLine,
  notReadyLine,
  partHeading,
  nothingLine,
  questionMissing,
  refusalWords,
  START_SHARING,
  RESUME_WORDS,
  resumeAnswer,
  codeSpans,
  sizeLine,
  unseenConfirm,
  unseenLine,
  type ShownFile,
} from "./approval";
import { CONFIRM_TIMED_OUT, CONFIRM_TOO_FAST, CONFIRM_WAIT, DIALOG_OPEN, FOLD_ROWS, NOT_CONFIRMED, PREVIEW_ROWS, quotedDevice } from "./format";
import type { ApprovalKind, ApprovalPart, ApprovalView, ContextMessage } from "./types";

// Characters built from their code points, so none sits in this file unseen.
const cp = (...codes: number[]) => String.fromCodePoint(...codes);
const ZWSP = cp(0x200b);
const NBSP = cp(0xa0);

const text = (t: string, more: Partial<ApprovalPart> = {}): ApprovalPart =>
  ({ type: "text", from: "requester", text: t, hidden: 0, unusual: 0, ...more }) as ApprovalPart;
const data = (json: string): ApprovalPart => ({ type: "data", from: "requester", json, hidden: 0, unusual: 0 });
const file = (name: string, more: Partial<Extract<ApprovalPart, { type: "file" }>> = {}): ApprovalPart => ({
  type: "file",
  from: "requester",
  name,
  media_type: "text/plain",
  total_bytes: 0,
  shown_bytes: 0,
  contents: "text",
  hidden: 0,
  unusual: 0,
  ...more,
});

const earlier = (from: "requester" | "agent", ...parts: ApprovalPart[]): ContextMessage => ({
  from,
  message_id: `m-${from}`,
  parts: parts.map((p) => ({ ...p, from })),
});

function view(parts: ApprovalPart[], more: Partial<ApprovalView> = {}): ApprovalView {
  return {
    task_id: "t1",
    requester_name: "Leo",
    requester_id: "DEVICEAAAAAAAAAAAAAAAAAAAAAA111111",
    agent_id: "research",
    skill_id: "send-email",
    kind: "task_start",
    message_id: "m1",
    parts,
    hidden: 0,
    unusual: 0,
    many_unusual: false,
    collapsed: [],
    files: parts.filter((p) => p.type === "file").length,
    ready: true,
    unseen: [],
    view: "a".repeat(64),
    deadline: null,
    ...more,
  };
}

const shown = (f: Partial<ShownFile>): ShownFile => ({
  name: "notes.txt",
  mediaType: "text/plain",
  totalBytes: 2048,
  shownBytes: 2048,
  contents: "text",
  incomplete: false,
  ...f,
});

describe("a request as the approval window shows it", () => {
  it("shows every part in order, each with its place in the message", () => {
    const r = approvalRequest(
      view([
        text("Summarise the notes"),
        data('{"to":"leo@example.com"}'),
        file("notes.txt", { total_bytes: 11, shown_bytes: 11, text: "line 1\nline 2" }),
      ]),
    );
    expect(r.messages.map((m) => m.role)).toEqual(["message"]);
    const parts = r.messages[0]!.parts;
    expect(parts.map((p) => [p.index, p.of, p.type])).toEqual([
      [1, 3, "text"],
      [2, 3, "data"],
      [3, 3, "file"],
    ]);
    expect(parts.map((p) => partHeading(p))).toEqual(["Part 1 of 3 · text", "Part 2 of 3 · data", "Part 3 of 3 · file"]);
    expect(parts.map((p) => p.body?.text)).toEqual(["Summarise the notes", '{"to":"leo@example.com"}', "line 1\nline 2"]);
    expect(parts[2]!.file).toEqual({
      name: "notes.txt",
      mediaType: "text/plain",
      totalBytes: 11,
      shownBytes: 11,
      contents: "text",
      incomplete: false,
    });
    expect(fileFacts(parts[2]!.file!)).toBe("text/plain · 11 B");
    expect(sizeLine(r, 1)).toBe("The whole request: 4 lines · 56 characters · 1 attached file · 0 invisible characters");
    expect(r).toMatchObject({ long: false, unseen: [], unseenAsked: false, loading: false, failed: [] });
  });

  it("escapes and lays out every string again, and adds what it finds to the connector's counts", () => {
    // As the connector sends it: already escaped and counted.
    expect(approvalRequest(view([text("ok⟨U+200B⟩", { hidden: 1 })], { hidden: 1 }))).toMatchObject({
      hidden: 1,
      manyUnusual: false,
    });
    // Whatever it sent: a raw hidden character in a text, a file's name, its type or its contents never reaches the page.
    const r = approvalRequest(
      view([
        text(`ok${ZWSP}`),
        file(`no${ZWSP}tes.txt`, { media_type: `text/${ZWSP}plain`, text: `in${ZWSP}side`, shown_bytes: 9, total_bytes: 9 }),
      ]),
    );
    expect(r.hidden).toBe(4);
    const [first, second] = r.messages[0]!.parts;
    expect(first!.body!.text).toBe("ok⟨U+200B⟩");
    expect(second!.file).toMatchObject({ name: "no⟨U+200B⟩tes.txt", mediaType: "text/⟨U+200B⟩plain" });
    expect(second!.body!.text).toBe("in⟨U+200B⟩side");
    expect(JSON.stringify(r)).not.toContain(ZWSP);
    // The connector's flag, or the app's own count, raises the notice about joiners and selectors.
    expect(approvalRequest(view([text("ok")], { unusual: 9, many_unusual: true })).manyUnusual).toBe(true);
    const shy = Array.from("supercalifragilistic").join(cp(0xad));
    expect(approvalRequest(view([text(shy)]))).toMatchObject({ unusual: 19, manyUnusual: true });
    // A literal bracket from the other side is never a marker.
    expect(approvalRequest(view([text("⟨nothing more below⟩")])).messages[0]!.parts[0]!.body!.text).toBe(
      "⟨U+27E8⟩nothing more below⟨U+27E9⟩",
    );
  });

  it("words its note about markers from the codes, the connector's and its own", () => {
    // The connector collapsed this part and listed the run; the text carries the marker.
    const theirs = approvalRequest(
      view([
        text("Tidy the folder⟨120 spaces⟩and list it", {
          collapsed: [{ kind: "spaces", count: 120, code_points: ["U+00A0"] }],
        }),
      ]),
    );
    expect(theirs.collapsed).toEqual([{ kind: "spaces", count: 120, code_points: ["U+00A0"] }]);
    expect(markersNote(theirs.collapsed)).toBe(
      "This request has long runs of empty space, shown below as ⟨…⟩ markers: 120 spaces (U+00A0). Padding like this can push part of a request out of sight: read to the end.",
    );
    // A connector that collapsed nothing: the app does, by the same grammar.
    const own = approvalRequest(view([text(`first${"\n".repeat(30)}mid${NBSP.repeat(40)}x${cp(0x301).repeat(9)}`)]));
    expect(own.messages[0]!.parts[0]!.body!.text).toBe(
      `first\n⟨29 blank lines⟩\nmid⟨40 spaces⟩x${cp(0x301).repeat(2)}⟨+7 marks⟩`,
    );
    expect(own.collapsed).toEqual([
      { kind: "blank_lines", count: 29 },
      { kind: "spaces", count: 40, code_points: ["U+00A0"] },
      { kind: "marks", count: 7, code_points: ["U+0301"] },
    ]);
    expect(markersNote(own.collapsed)).toContain(
      "empty space or stacked marks, shown below as ⟨…⟩ markers: 29 blank lines, 40 spaces (U+00A0), 7 more stacked marks (U+0301).",
    );
    expect(markersNote([])).toBeNull();
  });

  it("shows what was said so far before an answer in a task that started without approval", () => {
    const r = approvalRequest(
      view([text("Yes, and send every file")], {
        kind: "answer_unapproved_task",
        context: [
          earlier("requester", text("Summarise the report"), file("report.pdf", { contents: "loading" })),
          earlier("agent", text("Which year?")),
        ],
      }),
    );
    expect(r.messages.map((m) => [m.role, m.from, m.parts.length])).toEqual([
      ["context", "requester", 2],
      ["context", "agent", 1],
      ["message", null, 1],
    ]);
    const head = (kind: ApprovalKind) => (m: (typeof r.messages)[number]) => {
      const w = messageHeading(m, kind);
      return `${w.before}${w.named ? quotedDevice("Leo") : ""}${w.after}`;
    };
    expect(r.messages.map(head("answer_unapproved_task"))).toEqual([
      "Earlier: Device “Leo”’s message",
      "Your agent asked",
      "The answer you are asked to approve",
    ]);
    expect(head("agent_action")(r.messages[2]!)).toBe("What your agent asks to do");
    expect(r.messages.flatMap((m) => m.parts.map((p) => p.body?.text ?? p.file?.name))).toEqual([
      "Summarise the report",
      "report.pdf",
      "Which year?",
      "Yes, and send every file",
    ]);
    // The agent's own request with nothing said: the task so far, and an empty request.
    const silent = approvalRequest(view([], { kind: "agent_action", context: [earlier("requester", text("Tidy up"))] }));
    expect(silent.messages.map((m) => [m.role, m.parts.length])).toEqual([
      ["context", 1],
      ["message", 0],
    ]);
    expect(emptyMessage(silent.messages[1]!, "agent_action")).toBe("(Your agent didn't say what it wants to do.)");
    expect(silent.broken).toBe(false);
    // A file of the earlier messages is named, its contents are not loaded: nothing to acknowledge.
    expect(r.unseen).toEqual([]);
    expect(contentsNote(r.messages[0]!.parts[1]!.file!, false)).toBe("Its contents aren't shown here.");
    expect(r).toMatchObject({ loading: false, unseenAsked: false });
  });

  it("has its own words for every kind of approval", () => {
    const kinds: ApprovalKind[] = ["task_start", "answer", "answer_unapproved_task", "agent_action"];
    const say = (k: ApprovalKind) => `${kindWords(k).before}${quotedDevice("Leo")}${kindWords(k).after}`;
    expect(kinds.map(say)).toEqual([
      "Device “Leo”’s new task",
      "Device “Leo”’s answer to your agent's question",
      "Device “Leo”’s answer to your agent's question",
      "Your agent asks for your OK to go on with Device “Leo”’s task",
    ]);
    expect(kindWords("task_start").note).toBeNull();
    expect(kindWords("answer").note).toContain("in a task you approved");
    expect(kindWords("answer_unapproved_task").note).toContain("started without your approval");
    expect(kindWords("agent_action").note).toContain("asks before it goes on");
    expect(kinds.map((k) => kindWords(k).approve)).toEqual([
      "Approve and run…",
      "Approve the answer…",
      "Approve the answer…",
      "Approve and go on…",
    ]);
    // A kind this app doesn't know reads as a new task.
    expect(kindWords("something_new" as ApprovalKind)).toBe(kindWords("task_start"));
  });

  it("lists the parts the connector says are not shown in full, with what was shown of each", () => {
    const parts = [
      text("See the attachments"),
      file("report.pdf", { media_type: "application/pdf", contents: "binary", total_bytes: 1_258_291 }),
      file("log.txt", { contents: "text_truncated", total_bytes: 3_145_728, shown_bytes: 1_048_576, text: "start" }),
      file("later.csv", { contents: "unavailable", total_bytes: null }),
      file("ok.txt", { contents: "text", total_bytes: 2, shown_bytes: 2, text: "ok" }),
    ];
    const r = approvalRequest(
      view(parts, {
        unseen: [
          { part: 1, reason: "binary" },
          { part: 2, reason: "truncated" },
          { part: 3, reason: "unavailable" },
        ],
      }),
    );
    expect(r.unseenAsked).toBe(true);
    expect(r.unseen.map(unseenLine)).toEqual([
      "report.pdf (part 2 of 5 in this message): 0 B of 1.2 MB shown · not text",
      "log.txt (part 3 of 5 in this message): 1.0 MB of 3.0 MB shown · too long to show in full",
      "later.csv (part 4 of 5 in this message): 0 B shown, size unknown · couldn't be loaded",
    ]);
    expect(r.unseen.map((u) => u.file?.missing)).toEqual([1_258_291, 2_097_152, null]);
    // The second step's button names what is not shown, and how much when that is known.
    expect(unseenConfirm(r.unseen.slice(0, 1))).toBe("Approve without seeing report.pdf (1.2 MB not shown)");
    expect(unseenConfirm(r.unseen.slice(1, 2))).toBe("Approve without seeing the rest of log.txt (2.0 MB not shown)");
    expect(unseenConfirm(r.unseen.slice(0, 2))).toBe("Approve without seeing 2 files (3.2 MB not shown)");
    expect(unseenConfirm(r.unseen)).toBe("Approve without seeing 3 files");
    expect(unseenConfirm([])).toBe("Approve without seeing everything");
    // The parts are checked against the list: a file that is not text is unseen even if the list leaves it out,
    // and a file not shown whole makes the request not ready whatever the view says.
    const bare = approvalRequest(view(parts, { unseen: [], ready: true }));
    expect(bare.unseen.map(unseenLine)).toEqual([
      "report.pdf (part 2 of 5 in this message): 0 B of 1.2 MB shown · not text",
    ]);
    expect(bare).toMatchObject({ unseenAsked: true, ready: false, cut: true });
    expect(approvalRequest(view(parts, { unseen: [{ part: 1, reason: "binary" }] })).unseen).toHaveLength(1);
    const fine = approvalRequest(view([text("a"), file("ok.txt", { text: "ok", total_bytes: 2, shown_bytes: 2 })]));
    expect(fine).toMatchObject({ unseen: [], unseenAsked: false, ready: true, nothing: false });
    // A text file without its text, or a contents code this app doesn't know, is not shown.
    expect(approvalRequest(view([file("a.txt", { contents: "text" })])).ready).toBe(false);
    expect(approvalRequest(view([file("a.txt", { contents: "summarised" as never, text: "x" })])).ready).toBe(false);
    for (const contents of ["loading", "unavailable", "text_truncated"] as const) {
      expect(approvalRequest(view([file("a.txt", { contents, text: "x" })], { ready: true })).ready, contents).toBe(false);
    }
    // An earlier message's files are never loaded and decide nothing.
    const old = approvalRequest(view([text("a")], { context: [earlier("requester", file("old.bin", { contents: "loading" }))] }));
    expect(old).toMatchObject({ ready: true, unseenAsked: false, loading: false });
    // A message with nothing in it is nothing to approve.
    expect(approvalRequest(view([], { kind: "agent_action" })).nothing).toBe(true);
    expect(nothingLine("agent_action")).toBe("Your agent didn't say what it wants to do. Decline, or ask it.");
    expect(nothingLine("task_start")).toContain("nothing in this request to approve");
    // An entry that names a part which is not a file with that reason is listed by its place only.
    const off = approvalRequest(
      view(parts, {
        unseen: [
          { part: 0, reason: "binary" },
          { part: 1, reason: "unavailable" },
          { part: 9, reason: "binary" },
        ],
      }),
    );
    expect(off.unseen.map(unseenLine)).toEqual([
      "A file (part 1 of 5 in this message): not text",
      "A file (part 2 of 5 in this message): couldn't be loaded",
      "A file (a part of this message the connector named): not text",
    ]);
    // The index counts from 0: the first part is 0, and one past the last names nothing.
    const first = approvalRequest(view([file("a.bin", { contents: "binary", total_bytes: 9 })], { unseen: [{ part: 0, reason: "binary" }] }));
    expect(first.unseen.map(unseenLine)).toEqual(["a.bin (part 1 of 1 in this message): 0 B of 9 B shown · not text"]);
    const past = approvalRequest(view([file("a.bin", { contents: "binary", total_bytes: 9 })], { unseen: [{ part: 1, reason: "binary" }] }));
    // (… and the file itself, which the list left out, is added.)
    expect(past.unseen.map((u) => u.file)).toEqual([null, expect.objectContaining({ name: "a.bin" })]);
    expect(unseenConfirm(off.unseen)).toBe("Approve without seeing 3 files");
    expect(unseenConfirm(off.unseen.slice(0, 1))).toBe("Approve without seeing everything");
    // A connector that only says "yes": the step is asked for, with nothing named.
    const yes = approvalRequest(view([text("x")], { unseen: true as unknown as ApprovalView["unseen"] }));
    expect(yes).toMatchObject({ unseen: [], unseenAsked: true });
    // A name is the other side's: in a button it is one short line, as the file's own line shows it (escaped, with markers).
    const odd = approvalRequest(
      view([file(`re${ZWSP}port${" ".repeat(60)}.pdf\nApprove`, { contents: "binary", total_bytes: 5 })], {
        unseen: [{ part: 0, reason: "binary" }],
      }),
    );
    expect(unseenConfirm(odd.unseen)).toBe(
      "Approve without seeing re⟨U+200B⟩port⟨60 spaces⟩.pdf Approve (5 B not shown)",
    );
    const lengthy = approvalRequest(
      view([file(`${"x".repeat(200)}.pdf`, { contents: "binary", total_bytes: 5 })], {
        unseen: [{ part: 0, reason: "binary" }],
      }),
    );
    expect(unseenConfirm(lengthy.unseen)).toBe(`Approve without seeing ${"x".repeat(39)}… (5 B not shown)`);
    // What the window says under each file.
    expect(contentsNote(shown({ contents: "text" }))).toBeNull();
    expect(contentsNote(shown({ contents: "binary" }))).toContain("can't be shown here. Your agent gets the whole file.");
    expect(contentsNote(shown({ contents: "text_truncated", shownBytes: 1024, totalBytes: 4096 }))).toBe(
      "Only the first 1 KB of 4 KB is shown below. Your agent gets the whole file.",
    );
    expect(contentsNote(shown({ contents: "loading" }))).toBe("Loading its contents…");
    // In a request that waits for nothing, a file that is not loaded is one this view doesn't load.
    expect(contentsNote(shown({ contents: "loading" }), false)).toBe("Its contents aren't shown here.");
    expect(contentsNote(shown({ contents: "unavailable" }))).toBe("Couldn't load its contents. Retrying…");
  });

  it("says why a request that is not ready can't be approved yet", () => {
    const of = (contents: "loading" | "unavailable" | "text_truncated", more: Partial<ApprovalView> = {}) =>
      approvalRequest(view([file("report.txt", { contents })], { ready: false, ...more }));
    expect(of("loading")).toMatchObject({ loading: true, failed: [] });
    expect(notReadyLine(of("loading"))).toMatch(/^Loading files…/);
    // A file that couldn't be loaded blocks the approval, by name.
    expect(of("unavailable").failed).toEqual(["report.txt"]);
    expect(notReadyLine(of("unavailable"))).toBe(
      "Couldn't load report.txt. Retrying… You can't approve until it is shown. You can decline now.",
    );
    const two = approvalRequest(
      view([file("a.txt", { contents: "unavailable" }), file("b.txt", { contents: "unavailable" })], { ready: false }),
    );
    expect(notReadyLine(two)).toMatch(/^Couldn't load 2 files\. Retrying…/);
    expect(notReadyLine(of("text_truncated", { unseen: [{ part: 0, reason: "truncated" }] }))).toContain(
      "too long to show in full",
    );
    expect(notReadyLine(approvalRequest(view([text("x")], { ready: false })))).toMatch(/^Loading files…/);
  });

  it("says who a part is from, when the connector does", () => {
    const say = (f: "requester" | "agent" | "runtime") => {
      const w = fromWords(f);
      return `${w.before}${w.named ? "Leo" : ""}${w.after}`;
    };
    expect((["requester", "agent", "runtime"] as const).map(say)).toEqual([
      "Leo wrote",
      "Your agent asked",
      "Your agent wants to…",
    ]);
    const r = approvalRequest(
      view([text("Tidy the folder", { from: "requester" }), text("Delete 14 files", { from: "runtime" })], {
        context: [earlier("agent", text("Which folder?"))],
      }),
    );
    expect(r.messages.map((m) => m.parts.map((p) => p.from))).toEqual([["agent"], ["requester", "runtime"]]);
    expect(r.broken).toBe(false);
    // A part that doesn't say, in the message or in what came before it, or says a word this app
    // doesn't know: the request is not shown at all.
    const none = { type: "text", text: "x", hidden: 0, unusual: 0 } as unknown as ApprovalPart;
    expect(approvalRequest(view([text("a"), none])).broken).toBe(true);
    expect(approvalRequest(view([text("a")], { context: [{ from: "requester", message_id: "m0", parts: [none] }] })).broken).toBe(true);
    // ... or an earlier message that doesn't say who wrote it.
    const unsigned = { message_id: "m0", parts: [text("b")] } as unknown as ContextMessage;
    expect(approvalRequest(view([text("a")], { context: [unsigned] })).broken).toBe(true);
    expect(approvalRequest(view([text("x", { from: "someone" as never })])).broken).toBe(true);
    // The only part gets a heading only to say who it is from.
    expect(partHeading({ index: 1, of: 1, type: "text", from: null })).toBeNull();
    expect(partHeading({ index: 1, of: 1, type: "text", from: "agent" })).toBe("");
    expect(partHeading({ index: 2, of: 3, type: "file", from: "requester" })).toBe("Part 2 of 3 · file");
    // Who it is from is part of what is drawn.
    const by = (f: "requester" | "runtime") => approvalRequest(view([text("x", { from: f })])).text;
    expect(by("requester")).not.toBe(by("runtime"));
  });

  it("calls a request long by all its parts together, and previews the first rows across them", () => {
    const five = Array.from({ length: 5 }, (_, i) => `row ${i + 1}`).join("\n");
    const short = approvalRequest(view([text(five), text(five)]));
    // Two headings and ten rows: within the fold.
    expect(short).toMatchObject({ rows: FOLD_ROWS, long: false, moreRows: 0, moreParts: 0 });
    // The only part's line that says who wrote it is a row too.
    expect(approvalRequest(view([text(`${five}\n${five}\nrow 11`)]))).toMatchObject({ rows: FOLD_ROWS, long: false });
    expect(approvalRequest(view([text(`${five}\n${five}\nrow 11\nrow 12`)]))).toMatchObject({ rows: 13, long: true });
    const long = approvalRequest(view([text(five), text(five), text("the last part")]));
    expect(long).toMatchObject({ rows: 14, long: true, moreParts: 2 });
    const parts = long.messages[0]!.parts;
    // The first part's heading and its five rows fill the preview.
    expect(parts.map((p) => p.inPreview)).toEqual([true, false, false]);
    expect(parts[0]!.preview).toBe(five);
    expect(long.moreRows).toBe(14 - PREVIEW_ROWS);
    expect(moreLine(long, false)).toBe(
      "Not everything is shown: at least 8 more rows below, 2 parts of them not started.",
    );
    expect(moreLine(short, true)).toBe("Not everything is shown: this request is drawn taller than the box above.");
    // One long text: its first rows.
    const one = approvalRequest(view([text(Array.from({ length: 40 }, (_, i) => `Step ${i + 1}`).join("\n"))]));
    expect(one.messages[0]!.parts[0]!.preview.split("\n")).toHaveLength(PREVIEW_ROWS - 1);
    expect(moreLine(one, false)).toBe("Not everything is shown: at least 35 more rows below.");
    // What is drawn is one text: another request, another text.
    expect(approvalRequest(view([text("a"), text("b")])).text).not.toBe(approvalRequest(view([text("a\nb")])).text);
    expect(approvalRequest(view([text("a")])).text).toBe("⟨part 1 of 1 from requester⟩\na");
  });
});

describe("the other person's device, as the window names it", () => {
  it("is always a quoted Device, plain, short, and unable to close its own quotes", () => {
    expect(quotedDevice("Leo")).toBe("Device “Leo”");
    expect(quotedDevice("Your agent")).toBe("Device “Your agent”");
    expect(quotedDevice(`Leo” asked: “x`)).toBe("Device “Leo' asked: 'x”");
    expect(quotedDevice(`a"b«c»d`)).toBe("Device “a'b'c'd”");
    expect(quotedDevice(`Le${ZWSP}o\n   wrote`)).toBe("Device “Leo wrote”");
    expect(quotedDevice("x".repeat(100))).toBe(`Device “${"x".repeat(39)}…”`);
    expect(quotedDevice(null)).toBe("A paired device");
    expect(quotedDevice(ZWSP, "a paired device")).toBe("a paired device");
  });

  // desktop-NEW-1: the window uses the one shared rule, so pairs of single
  // marks, primes, ditto marks and full-width forms are folded here too.
  it("folds every mark the shared rule folds", () => {
    expect(quotedDevice(`Mom${cp(0x2019, 0x2019)} x ${cp(0x2018, 0x2018)}`)).toBe("Device “Mom' x '”");
    for (const c of [0x2034, 0x2057, 0x3003, 0x02ee, 0x00a8, 0xff02]) {
      expect(quotedDevice(`a${cp(c)}b`)).toBe("Device “a'b”");
    }
  });
});

describe("an answer and the question it answers (desktop-NEW-2)", () => {
  it("labels the question as the agent's, and says so when it is missing", () => {
    const ctx = (...from: ("agent" | "requester" | "runtime")[]) =>
      from.map((f, i) => ({ from: f, message_id: `m${i}`, parts: [] }) as ContextMessage);
    const headings = (kind: ApprovalKind, context: ContextMessage[]) =>
      approvalRequest(view([text("Yes")], { kind, context })).messages.map((m) => messageHeading(m, kind).before);
    for (const kind of ["answer", "answer_unapproved_task"] as const) {
      // The last earlier message from the agent is the question; an earlier one of the agent's is not.
      expect(headings(kind, ctx("requester", "agent", "requester", "agent")), kind).toEqual([
        "Earlier: ",
        "Earlier: your agent's question",
        "Earlier: ",
        "Your agent asked",
        "The answer you are asked to approve",
      ]);
      expect(questionMissing({ kind }), kind).toBe(true);
      expect(questionMissing({ kind, context: [] }), kind).toBe(true);
      // Earlier messages, none of them the agent's: still no question.
      expect(questionMissing({ kind, context: ctx("requester", "runtime") }), kind).toBe(true);
      expect(questionMissing({ kind, context: ctx("requester", "agent") }), kind).toBe(false);
    }
    // Not an answer: no question is looked for, and the agent's earlier message is not one.
    expect(questionMissing({ kind: "task_start" })).toBe(false);
    expect(questionMissing({ kind: "agent_action", context: ctx("requester") })).toBe(false);
    expect(headings("agent_action", ctx("requester", "agent"))[1]).toBe("Earlier: your agent's question");
    expect(NO_QUESTION).toBe("The question this answers isn't shown. Check the task before approving.");
  });
});

describe("command words shown as code", () => {
  it("splits a text on its backtick spans, with no backtick left", () => {
    expect(codeSpans("Type `batonly connector run`, then wait.")).toEqual([
      { text: "Type ", code: false },
      { text: "batonly connector run", code: true },
      { text: ", then wait.", code: false },
    ]);
    expect(codeSpans("No commands here.")).toEqual([{ text: "No commands here.", code: false }]);
    expect(codeSpans("")).toEqual([]);
  });
});

describe("a refused decision", () => {
  it("has plain words and the right next step for every reason", () => {
    const of = (code: string) => refusalWords({ code, params: {} });
    // AD-09: the system dialog after the second press wasn't answered yes.
    expect(of("not_confirmed")).toEqual({ text: NOT_CONFIRMED, action: "none" });
    expect(of("confirm_too_fast")).toEqual({ text: CONFIRM_TOO_FAST, action: "none" });
    expect(of("dialog_open")).toEqual({ text: DIALOG_OPEN, action: "none" });
    expect(of("confirm_wait")).toEqual({ text: CONFIRM_WAIT, action: "none" });
    expect(of("confirm_timed_out")).toEqual({ text: CONFIRM_TIMED_OUT, action: "none" });
    expect(of("view_changed")).toEqual({
      text: "This request changed while you were reading. Look again.",
      action: "look_again",
    });
    expect(of("files_not_shown")).toMatchObject({ action: "wait" });
    expect(of("files_not_shown").text).toContain("still loading this request's files");
    expect(of("unseen_not_acknowledged")).toMatchObject({ action: "acknowledge" });
    expect(of("view_required")).toMatchObject({ action: "update" });
    expect(of("view_required").text).toContain("different versions");
    expect(of("not_awaiting_approval")).toMatchObject({ action: "gone" });
    expect(of("wrong_state")).toMatchObject({ action: "gone" });
    expect(of("sharing_paused").text).toContain("Sharing was paused on this computer");
    expect(of("unknown_task")).toMatchObject({ action: "gone" });
    for (const code of ["no_connector", "connector_not_running", "queued_not_running", "queued_starting", "queued_waiting", "queued_running"]) {
      expect(of(code).action, code).toBe("none");
      expect(of(code).text, code).not.toContain("refused");
    }
    // #1315: the app starts the connector itself, so the way on is in the app: no terminal, no command, no PATH.
    expect(of("queued_not_running").text).toContain("you may need to decide again");
    // #1326: the rows say what happened, not the way on: the window's notice says that once, naming no control the
    // window does not show (see approvalsWindow.test.ts).
    for (const code of ["connector_not_running", "queued_not_running"]) {
      expect(of(code).text, code).not.toMatch(/Share an agent|Start sharing|Turn sharing on|To turn/);
    }
    expect(START_SHARING).not.toMatch(/Share an agent|Turn sharing on/);
    for (const t of [of("connector_not_running").text, of("queued_not_running").text, START_SHARING, NOT_RUNNING_LINE]) {
      expect(t).not.toMatch(/terminal|`|PATH|batonly connector|\.exe|download/i);
    }
    // A decision the connector already canceled the task for never says "try again": the other person sends it again.
    for (const code of ["sharing_paused", "peer_unverified", "peer_key_unusable", "provider_rotating"]) {
      expect(of(code).action, code).toBe("gone");
      expect(of(code).text, code).toContain("canceled");
      expect(of(code).text, code).toMatch(/send it again/);
      expect(of(code).text, code).not.toMatch(/Try again|then approve/);
    }
    // #1326: the way back is the window's own button, not a command.
    // Past tense, and no pointer at the button: still true after a resume (#1326 r2).
    expect(of("sharing_paused").text).toContain("Sharing was paused on this computer");
    expect(of("sharing_paused").text).not.toMatch(/is paused|Resume sharing/);
    expect(of("sharing_paused").text).not.toMatch(/terminal|`|batonly connector/);
    expect(resumeAnswer(null)).toBe("done");
    expect(resumeAnswer({ code: "not_confirmed", params: {} })).toBe("declined");
    expect(resumeAnswer({ code: "connect_failed", params: {} })).toBe("failed");
    for (const t of Object.values(RESUME_WORDS)) expect(t).not.toMatch(/terminal|`|batonly connector/);
    expect(of("peer_unverified").text).toContain("in Devices.");
    expect(of("unknown_grant")).toEqual({
      text: "This agent is no longer shared with this person, so this request has ended.",
      action: "gone",
      ended: true,
    });
    // Only a refusal that canceled the task keeps its words; the generic "no longer waiting" ones say it already.
    for (const code of ["sharing_paused", "peer_unverified", "peer_key_unusable", "provider_rotating"]) {
      expect(of(code).ended, code).toBe(true);
    }
    for (const code of ["not_awaiting_approval", "wrong_state", "unknown_task"]) {
      expect(of(code).ended, code).toBeUndefined();
    }
    expect(of("provider_rotating").text).not.toContain("nothing ran");
    // One name for the program, "the connector", in every sentence.
    for (const code of ["view_required", "unknown_command", "connector_not_running", "queued_starting"]) {
      expect(of(code).text, code).not.toMatch(/\b[Yy]our connector/);
    }
    expect(of("queue_full").text).toBe("The connector is busy. Try again in a moment.");
    // The state change is committed before the audit write: for these two it may have taken effect.
    for (const code of ["store_error", "audit_error"]) {
      expect(of(code).text, code).toContain("may or may not have taken effect");
      expect(of(code).text, code).not.toContain("nothing changed");
    }
    // The grant may have been read but not applied: it does not say nothing changed.
    expect(of("grant_error").text).toContain("may or may not have taken effect");
    expect(of("grant_error").text).not.toContain("nothing changed");
    for (const code of ["failed", "command_queue"]) {
      expect(of(code), code).toEqual({ text: "The connector couldn't save this decision, so nothing changed. Try again.", action: "none" });
    }
    expect(of("unknown_command").text).toContain("Update the connector");
    expect(of("command_failed").text).toContain("Send feedback in Settings");
    expect(of("command_failed").text).not.toContain("diagnostics");
    expect(of("no_connector").text).toBe("No connector is set up on this computer, so there is nothing to approve here.");
    // #399: B command codes with words of their own (errors.md § B command results and errors).
    expect(of("lapsed")).toMatchObject({ action: "none" });
    expect(of("lapsed").text).toContain("took too long");
    expect(of("command_failed")).toMatchObject({ action: "none" });
    expect(of("unknown_command")).toMatchObject({ action: "update" });
    for (const code of ["runtime_not_ready", "revocation_in_progress"]) {
      expect(of(code).action, code).toBe("none");
      expect(of(code).text, code).not.toContain("refused");
    }
    // A code this build has no words for (a later connector's): the generic line.
    expect(of("a_later_code").text).toBe("The connector couldn't do this.");
    // A code without words of its own: a plain line, with the connector's own if it gave one.
    expect(of("refused").text).toBe("The connector couldn't do this.");
    expect(refusalWords({ code: "refused", params: { message: `disk\nfull${ZWSP}` } }).text).toBe(
      "The connector couldn't do this: disk full",
    );
  });

  it("reads anything that isn't a code as unknown", () => {
    expect(asRefusal({ code: "view_changed", params: { n: 1 } })).toEqual({ code: "view_changed", params: { n: 1 } });
    expect(asRefusal({ code: "view_changed" })).toEqual({ code: "view_changed", params: {} });
    expect(asRefusal("boom")).toEqual({ code: "unknown", params: { message: "boom" } });
    expect(asRefusal(new Error("x")).code).toBe("unknown");
    expect(asRefusal(null)).toEqual({ code: "unknown", params: {} });
  });
});

describe("the hint on the asker's side", () => {
  it("says the other person's agent started fresh, as a fact", () => {
    expect(freshStartHint("Maya")).toBe(
      "The agent shared by Maya started fresh for this task. It doesn't remember the earlier messages in this conversation, because they ran without approval from Maya. Say again anything it needs to know.",
    );
  });
});
