// @vitest-environment happy-dom
//
// The screens where a press decides something (approving a task, trusting
// a device key, pairing), through the real components
// with the Rust side (lib/api) replaced: what is in view before the press,
// what a row does when the list changes, and what one press can do.
// Audit CN-02, AD-02, AD-03, AD-05, AD-06 and AD-09. The Send dialog and task
// view tests went with those screens (C60, #1461).

import { flushSync, mount, unmount } from "svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NOT_RUNNING_LINE, QUEUED_RUNNING_AGAIN, RESUME_WORDS, START_SHARING, TURN_ON_BUTTON, refusalWords } from "../lib/approval";
import { NO_FACTS, pressed, refused, resumeAnswered, resumePressed, windowLines, type WindowFacts, type WindowLines } from "../lib/approvalsWindow";
import { TURN_ON_NOT_NOW } from "../lib/shareFlow";
import { SETTLE_MS } from "../lib/steady";
import type {
  ApprovalPart,
  ApprovalsState,
  ApprovalView,
  ContextMessage,
  FileContents,
  PeerView,
} from "../lib/types";

vi.mock("../lib/api", () => ({
  api: {
    cardBoxOpen: vi.fn(),
    connectorResume: vi.fn(),
    confirmPeer: vi.fn(),
    unpair: vi.fn(),
    friendAgentRemove: vi.fn(),
    friendAgentFinishRemoving: vi.fn(),
    dismissPeerNotice: vi.fn(),
    pairStart: vi.fn(),
    pairLinkRelay: vi.fn(),
    pairingState: vi.fn(),
    pairCancel: vi.fn(),
    pairDecide: vi.fn(),
    pairingQr: vi.fn(),
    onPairingChanged: vi.fn(),
    send: vi.fn(),
    pickFiles: vi.fn(),
    forgetPicks: vi.fn(),
    restoreFiles: vi.fn(),
    forgetRestore: vi.fn(),
    estimateCost: vi.fn(),
    billingStatus: vi.fn(),
    onStatusChanged: vi.fn(),
    explainReason: vi.fn(),
    cancel: vi.fn(),
    resubmit: vi.fn(),
    answer: vi.fn(),
    revealResults: vi.fn(),
  },
}));

import { api } from "../lib/api";
import { kept } from "../lib/kept";
import ApprovalsDialog from "./ApprovalsDialog.svelte";
import PairDialog from "./PairDialog.svelte";
import PeersDialog from "./PeersDialog.svelte";

const mocked = vi.mocked(api);

// A direction override, as a name from the other side may carry one.
const RLO = String.fromCodePoint(0x202e);

let mounted: Record<string, unknown>[] = [];

// The test DOM may not implement modal dialogs.
function polyfillDialog() {
  const proto = HTMLDialogElement.prototype;
  proto.showModal = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  proto.close = function (this: HTMLDialogElement) {
    this.removeAttribute("open");
    this.dispatchEvent(new Event("close"));
  };
}

// The test DOM lays nothing out. What a request's text is "drawn" as here:
// 20 px a line, 8 px of padding above and below, and a height by its line
// breaks, unless a test says how tall a text is drawn (`drawn`), as a
// font would for glyphs wider or taller than their count.
const LINE = 20;
const PAD = 8;
const drawn = new Map<string, number>();
let layout = true;
const realStyle = globalThis.getComputedStyle.bind(globalThis);
function fakeLayout() {
  drawn.clear();
  layout = true;
  Object.defineProperty(HTMLElement.prototype, "scrollHeight", {
    configurable: true,
    get(this: HTMLElement) {
      if (!layout) return 0;
      // A request's box: the other person's words, part after part, and
      // a row for each of the app's own lines in it (headings, file lines).
      const words = [...this.querySelectorAll('[data-testid="words"]')];
      const text = words.length > 0 ? words.map((w) => w.textContent ?? "").join("\n") : (this.textContent ?? "").trim();
      const own = this.querySelectorAll("p").length;
      return (drawn.get(text) ?? text.split("\n").length + own) * LINE + 2 * PAD;
    },
  });
  vi.spyOn(globalThis, "getComputedStyle").mockImplementation((el: Element, pseudo?: string | null) => {
    const style = realStyle(el, pseudo);
    return new Proxy(style, {
      get(target, key) {
        if (key === "lineHeight") return layout ? `${LINE}px` : "normal";
        if (key === "paddingTop" || key === "paddingBottom") return `${PAD}px`;
        const value = Reflect.get(target, key);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  });
}

beforeEach(() => {
  polyfillDialog();
  fakeLayout();
  localStorage.clear();
  // Drafts and the pairing name are kept by the Rust side (lib/kept.ts); the window's copy starts empty.
  kept.clear();
  vi.clearAllMocks();
  vi.useFakeTimers();
  mocked.cardBoxOpen.mockResolvedValue(undefined);
  mocked.confirmPeer.mockResolvedValue({
    device_id: "dev-b",
    name: "Sam",
    session: "019a9b00-0000-7000-8000-000000000001",
    side: "initiator",
    stage: "waiting_for_peer",
    expires_at: "2026-11-19T10:15:00Z",
  });
  mocked.unpair.mockResolvedValue(undefined);
  mocked.pairLinkRelay.mockResolvedValue(null);
  mocked.pairingState.mockResolvedValue(null);
  mocked.pairingQr.mockResolvedValue(null);
  mocked.onPairingChanged.mockResolvedValue(() => {});
  mocked.pairStart.mockResolvedValue({ id: 1, stage: "connecting" } as never);
  mocked.pairCancel.mockResolvedValue(undefined);
  mocked.estimateCost.mockResolvedValue(null);
  mocked.billingStatus.mockResolvedValue({ needed: true, state: "set", last4: "wxyz", problem: null, exposed_dir: null });
  mocked.onStatusChanged.mockResolvedValue(() => {});
  mocked.explainReason.mockResolvedValue(null);
  mocked.forgetPicks.mockResolvedValue(undefined);
  mocked.forgetRestore.mockResolvedValue(undefined);
  mocked.pickFiles.mockResolvedValue([]);
});

afterEach(() => {
  for (const c of mounted) void unmount(c);
  mounted = [];
  flushSync();
  document.body.innerHTML = "";
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** Let promises settle and Svelte apply what they changed (timers stand still). */
async function settle() {
  for (let i = 0; i < 10; i++) {
    await Promise.resolve();
    flushSync();
  }
}

/** Let the pause after a change of a list run out. */
async function wait(ms: number = SETTLE_MS) {
  vi.advanceTimersByTime(ms);
  await settle();
}

// The isolation marks around a name (U+2068 … U+2069) are invisible: text is read without them.
const clean = (s: string | null | undefined) => s?.replace(/[\u2068\u2069]/g, "").replace(/\s+/g, " ").trim() ?? "";
const all = <T extends Element = HTMLElement>(sel: string, root: ParentNode = document.body) => [
  ...root.querySelectorAll<T>(sel),
];
const buttonIn = (root: ParentNode, name: string) =>
  all<HTMLButtonElement>("button", root).find((b) => clean(b.textContent).startsWith(name)) ?? null;
function press(b: HTMLButtonElement | null) {
  if (!b) throw new Error("no such button");
  // As a browser: a disabled button takes no click.
  if (!b.disabled) b.click();
  flushSync();
}

// --- B's approvals -------------------------------------------------------

const DEVICE = "DEVICEAAAAAAAAAAAAAAAAAAAAAA111111";

// The connector's name for a view, as far as these tests need one: another
// for whatever is shown differently.
function viewOf(v: Pick<ApprovalView, "task_id" | "kind" | "message_id" | "parts" | "context" | "ready">): string {
  const s = JSON.stringify([v.task_id, v.kind, v.message_id, v.parts, v.context ?? [], v.ready]);
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (Math.imul(h, 31) + s.charCodeAt(i)) >>> 0;
  return `view-${h.toString(16).padStart(8, "0")}`;
}

// An earlier message shown with a request.
const earlier = (from: "requester" | "agent", ...parts: ApprovalPart[]): ContextMessage => ({
  from,
  message_id: `m-${from}-${parts.length}`,
  parts: parts.map((p) => ({ ...p, from })),
});
const textPart = (text: string): ApprovalPart => ({ type: "text", from: "requester", text, hidden: 0, unusual: 0 });
function filePart(name: string, contents: FileContents, more: Partial<Extract<ApprovalPart, { type: "file" }>> = {}): ApprovalPart {
  return {
    type: "file",
    from: "requester",
    name,
    media_type: "text/plain",
    total_bytes: 0,
    shown_bytes: 0,
    contents,
    hidden: 0,
    unusual: 0,
    ...more,
  };
}

/** A waiting request of the given parts (a text is one text part), with the view the connector would name. */
function approval(id: string, parts: string | ApprovalPart[], more: Partial<ApprovalView> = {}): ApprovalView {
  const base = {
    task_id: id,
    requester_name: "Mom",
    requester_id: DEVICE,
    agent_id: "research",
    skill_id: "send-email",
    kind: "task_start" as const,
    message_id: `m-${id}`,
    parts: typeof parts === "string" ? [textPart(parts)] : parts,
    hidden: 0,
    unusual: 0,
    many_unusual: false,
    collapsed: [],
    files: 0,
    ready: true,
    unseen: [],
    deadline: null,
    ...more,
  };
  return { ...base, view: more.view ?? viewOf(base) };
}

function openApprovals(items: ApprovalView[], onRefresh: () => void = vi.fn()) {
  const props = $state<{ info: ApprovalsState; onClose: () => void; onRefresh: () => void }>({
    info: { available: true, running: true, problem: null, items },
    onClose: vi.fn(),
    onRefresh,
  });
  mounted.push(mount(ApprovalsDialog, { target: document.body, props }));
  flushSync();
  return {
    set(next: ApprovalView[]) {
      props.info = { ...props.info, items: next };
      flushSync();
    },
    running(on: boolean) {
      props.info = { ...props.info, running: on };
      flushSync();
    },
  };
}

const item = (id: string) => document.body.querySelector<HTMLElement>(`article[data-task="${id}"]`)!;
// The other person's words as the row shows them, part after part.
const shownText = (id: string) =>
  all('[data-testid="words"]', item(id))
    .map((w) => w.textContent ?? "")
    .join("\n");
const order = () => all("article[data-task]").map((a) => a.dataset.task);

describe("B's approval of a task", () => {

  it("always says how much there is, and shows padding as markers with both ends in view", async () => {
    const padded = `Tidy the shared folder, please${"\n".repeat(25)}And list what you moved`;
    openApprovals([approval("t1", padded, { files: 2 })]);
    await wait();
    expect(clean(item("t1").querySelector('[data-testid="size"]')!.textContent)).toBe(
      "The whole request: 26 lines · 78 characters · 2 attached files · 0 invisible characters",
    );
    expect(shownText("t1")).toBe("Tidy the shared folder, please\n⟨24 blank lines⟩\nAnd list what you moved");
    expect(clean(item("t1").querySelector('[data-testid="padding"]')!.textContent)).toContain("24 blank lines");
    // Everything is in view, so nothing has to be opened first.
    expect(item("t1").querySelector('[data-testid="more"]')).toBeNull();
    expect(buttonIn(item("t1"), "Open")!.disabled).toBe(false);

    document.body.innerHTML = "";
    openApprovals([approval("t2", `Tidy the folder${"\u00A0".repeat(120)}and list it`)]);
    await wait();
    expect(shownText("t2")).toBe("Tidy the folder⟨120 spaces⟩and list it");
  });


  it("counts tabs by the width they draw, so rows of them can't pass for a short request", async () => {
    // Twelve short-looking lines, each drawn over several rows by its tabs.
    const tabbed = Array.from({ length: 12 }, (_, i) => `${i}.${"\t.".repeat(20)}`).join("\n");
    openApprovals([approval("t1", `${tabbed}\nand then the rest`)]);
    await wait();
    expect(item("t1").querySelector('[data-testid="more"]')).not.toBeNull();
    // A run of tabs is shown as a marker, like a run of spaces.
    document.body.innerHTML = "";
    openApprovals([approval("t2", `first${"\t".repeat(40)}last`)]);
    await wait();
    expect(shownText("t2")).toBe("first⟨40 tabs⟩last");
  });


  it("takes a request as long when what was drawn can't be measured", async () => {
    layout = false;
    openApprovals([approval("t1", "A short request")]);
    await wait();
    expect(item("t1").querySelector('[data-testid="more"]')).not.toBeNull();
    press(buttonIn(item("t1"), "Show everything"));
    await wait();
  });

  it("measures again when the window is resized", async () => {
    const text = "One line that wraps over many rows in a narrow window";
    openApprovals([approval("t1", text)]);
    await wait();
    // The window gets narrow: the same text is drawn over twenty rows.
    drawn.set(text, 20);
    window.dispatchEvent(new Event("resize"));
    await settle();
    expect(item("t1").querySelector('[data-testid="more"]')).not.toBeNull();
    // Wide again: it fits, and nothing has to be opened.
    drawn.clear();
    window.dispatchEvent(new Event("resize"));
    await settle();
    expect(item("t1").querySelector('[data-testid="more"]')).toBeNull();
  });

  it("starts the keyboard on the heading, and a button that can't be pressed takes no focus", async () => {
    const long = Array.from({ length: 40 }, (_, i) => `part ${i}`).join("\n");
    openApprovals([approval("t1", long)]);
    await settle();
    expect(document.activeElement?.tagName).toBe("H2");
    // Paused while the list settles: the keyboard can't reach the button.
    const open = buttonIn(item("t1"), "Open")!;
    expect(open.disabled).toBe(true);
    expect(open.matches(":disabled")).toBe(true);
  });

  it("counts a request as opened only for the text that was opened", async () => {
    const long = (word: string) => Array.from({ length: 40 }, (_, i) => `${word} ${i}`).join("\n");
    const list = openApprovals([approval("t1", long("one"))]);
    await wait();
    press(buttonIn(item("t1"), "Show everything"));
    await wait();
    list.set([approval("t1", long("two"))]);
    await wait();
    expect(item("t1").querySelector('[data-testid="more"]')).not.toBeNull();
  });

  it("keeps every row where it was when the list changes, and pauses the buttons", async () => {
    const list = openApprovals([approval("t1", "one"), approval("t2", "two"), approval("t3", "three")]);
    await wait();
    // The first task is withdrawn and a new one arrives.
    list.set([approval("t3", "three"), approval("t0", "zero"), approval("t2", "two")]);
    await settle();
    expect(order()).toEqual(["t1", "t2", "t3", "t0"]);
    // The row that went stays, marked, with nothing to press.
    expect(item("t1").querySelector('[data-testid="gone"]')).not.toBeNull();
    expect(all("button", item("t1"))).toEqual([]);
    // The buttons pause.
    for (const id of ["t2", "t3", "t0"]) {
      expect(buttonIn(item(id), "Open")!.disabled, id).toBe(true);
      expect(buttonIn(item(id), "Open")!.disabled, id).toBe(true);
    }
    press(buttonIn(item("t3"), "Open"));
    await wait(SETTLE_MS - 1);
    expect(buttonIn(item("t3"), "Open")!.disabled).toBe(true);
    await wait(1);
    expect(buttonIn(item("t3"), "Open")!.disabled).toBe(false);
    expect(mocked.cardBoxOpen).not.toHaveBeenCalled();
  });

  it("lets a row that only arrives at the end disturb no other row", async () => {
    const list = openApprovals([approval("t1", "one"), approval("t2", "two")]);
    await wait();
    // Another task arrives below: nothing above it moved.
    list.set([approval("t1", "one"), approval("t2", "two"), approval("t3", "three")]);
    await settle();
    expect(order()).toEqual(["t1", "t2", "t3"]);
    // The rows already there take presses.
    expect(buttonIn(item("t1"), "Open")!.disabled).toBe(false);
    expect(buttonIn(item("t2"), "Open")!.disabled).toBe(false);
    // Only the new row's own buttons pause (it sits where Close was).
    expect(buttonIn(item("t3"), "Open")!.disabled).toBe(true);
    expect(buttonIn(item("t3"), "Open")!.disabled).toBe(true);
    await wait();
    expect(buttonIn(item("t3"), "Open")!.disabled).toBe(false);
    press(buttonIn(item("t1"), "Open"));
    await settle();
    expect(mocked.cardBoxOpen).toHaveBeenCalledExactlyOnceWith("t1");
  });

  it("pauses the buttons when an error comes back and a row grows", async () => {
    openApprovals([approval("t1", "one"), approval("t2", "two"), approval("t3", "three")]);
    await wait();
    // An error appears in a row (Open was refused): the rows after it move.
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "refused", params: {} });
    press(buttonIn(item("t2"), "Open"));
    await settle();
    expect(clean(item("t2").textContent)).toContain("The connector couldn't do this.");
    expect(buttonIn(item("t3"), "Open")!.disabled).toBe(true);
    await wait();
    expect(buttonIn(item("t3"), "Open")!.disabled).toBe(false);
    // And for a long request opened in full.
    document.body.innerHTML = "";
    const long = Array.from({ length: 40 }, (_, i) => `part ${i}`).join("\n");
    openApprovals([approval("l1", long), approval("l2", "two")]);
    await wait();
    press(buttonIn(item("l1"), "Show everything"));
    await settle();
    expect(buttonIn(item("l2"), "Open")!.disabled).toBe(true);
    expect(buttonIn(item("l1"), "Open")!.disabled).toBe(true);
    await wait();
    expect(buttonIn(item("l1"), "Open")!.disabled).toBe(false);
  });



  it("shows who asked by name and device ID, plain, and says when the name is not unique", async () => {
    openApprovals([
      approval("t1", "one", { requester_name: `Sam's${RLO} Mac${" ".repeat(200)}Batonly`, name_shared: true }),
      approval("t2", "two"),
    ]);
    await wait();
    const header = clean(item("t1").querySelector("header")!.textContent);
    expect(header).toContain("Device “Sam's Mac Batonly” DEVICE…111111 asks to use send-email on research");
    expect(item("t1").querySelector('[data-testid="name-shared"]')).not.toBeNull();
    expect(item("t2").querySelector('[data-testid="name-shared"]')).toBeNull();
  });

  it("notes a direct ask for the agent's instructions, in words and never as the code (#424)", async () => {
    openApprovals([
      approval("t1", "one", { extraction_flag: "reveal_instructions" }),
      approval("t2", "two", { extraction_flag: "brand_new_rule" }),
      approval("t3", "three"),
    ]);
    await wait();
    const note = (id: string) => item(id).querySelector('[data-testid="extraction"]');
    expect(clean(note("t1")!.textContent)).toBe(
      "A message in this task looks like it asks the agent to reveal its instructions. A match can be a false alarm, and only direct asks are noticed. It is up to you whether to approve.",
    );
    expect(clean(note("t2")!.textContent)).toContain("A message in this task looks like a direct ask for the agent's skill or system instructions.");
    expect(clean(item("t2").textContent)).not.toContain("brand_new_rule");
    expect(note("t3")).toBeNull();
    // A note only: the card can still be opened.
    expect(buttonIn(item("t1"), "Open")!.disabled).toBe(false);
  });

  it("does not note a direct ask on a row that is no longer waiting (#424)", async () => {
    const list = openApprovals([
      approval("t1", "one", { extraction_flag: "ask_instructions" }),
      approval("t2", "two"),
    ]);
    await wait();
    expect(item("t1").querySelector('[data-testid="extraction"]')).not.toBeNull();
    list.set([approval("t2", "two")]);
    await settle();
    expect(item("t1").querySelector('[data-testid="gone"]')).not.toBeNull();
    expect(item("t1").querySelector('[data-testid="extraction"]')).toBeNull();
  });
  // --- The structured view (#448; audit CN-02, CN-03) ----------------------

  const kindLine = (id: string) => clean(item(id).querySelector('[data-testid="kind"]')!.textContent);
  // A card has one button, "Open": the decision box decides (C47).
  const firstPress = (id: string) =>
    item(id).querySelector<HTMLButtonElement>('[data-testid="open-card"]');
  const leo = { requester_name: "Leo" };

  it("words a new task as one, and shows each part under its place with files by name, type, size and contents", async () => {
    openApprovals([
      approval(
        "t1",
        [
          textPart("Summarise the attached notes"),
          { type: "data", from: "requester", json: '{"to":"leo@example.com"}', hidden: 0, unusual: 0 },
          filePart("notes.txt", "text", { total_bytes: 2048, shown_bytes: 2048, text: "Line one\nLine two" }),
        ],
        { ...leo, files: 1 },
      ),
    ]);
    await wait();
    expect(kindLine("t1")).toBe("Device “Leo”’s new task");
    expect(item("t1").querySelector('[data-testid="kind"]')!.getAttribute("data-kind")).toBe("task_start");
    expect(item("t1").querySelector('[data-testid="kind-note"]')).toBeNull();
    expect(all('[data-testid="part-label"]', item("t1")).map((l) => clean(l.textContent))).toEqual([
      "Part 1 of 3 · text Device “Leo” wrote",
      "Part 2 of 3 · data Device “Leo” wrote",
      "Part 3 of 3 · file Device “Leo” wrote",
    ]);
    expect(all('[data-testid="words"]', item("t1")).map((w) => w.textContent)).toEqual([
      "Summarise the attached notes",
      '{"to":"leo@example.com"}',
      "Line one\nLine two",
    ]);
    const file = item("t1").querySelector('[data-testid="file"]')!;
    expect(clean(file.textContent)).toBe("File notes.txt · text/plain · 2 KB");
    expect(file.getAttribute("data-contents")).toBe("text");
    // All of it is shown: nothing to acknowledge, the ordinary press.
    expect(item("t1").querySelector('[data-testid="file-note"]')).toBeNull();
    expect(clean(firstPress("t1")!.textContent)).toBe("Open");
    // A single part needs no "part 1 of 1": only who it is from.
    document.body.innerHTML = "";
    openApprovals([approval("t2", "Just this", leo)]);
    await wait();
    expect(all('[data-testid="part-label"]', item("t2")).map((l) => clean(l.textContent))).toEqual(["Device “Leo” wrote"]);
  });

  it("words an answer as an answer, and says the agent gets it only on approval", async () => {
    openApprovals([
      approval("t1", "The 2025 one", { ...leo, kind: "answer", context: [earlier("agent", textPart("Which year?"))] }),
    ]);
    await wait();
    expect(kindLine("t1")).toBe("Device “Leo”’s answer to your agent's question");
    expect(clean(item("t1").querySelector('[data-testid="kind-note"]')!.textContent)).toContain(
      "Your agent asked a question in a task you approved.",
    );
    // desktop-NEW-2: the question the answer answers is shown before it, under its own label.
    expect(item("t1").querySelector('[data-testid="no-question"]')).toBeNull();
    expect(all('[data-testid="message"], [data-testid="words"]', item("t1")).map((e) => clean(e.textContent))).toEqual([
      "Your agent asked",
      "Which year?",
      "The answer you are asked to approve",
      "The 2025 one",
    ]);
    expect(all('[data-testid="part-from"]', item("t1")).map((l) => clean(l.textContent))).toEqual([
      "Your agent asked",
      "Device “Leo” wrote",
    ]);
  });

  it("warns when an answer comes without the question it answers (desktop-NEW-2)", async () => {
    openApprovals([approval("t1", "The 2025 one", { ...leo, kind: "answer" })]);
    await wait();
    expect(clean(item("t1").querySelector('[data-testid="no-question"]')!.textContent)).toBe(
      "The question this answers isn't shown. Check the task before approving.",
    );
    expect(item("t1").querySelector('[data-testid="message"]')).toBeNull();
    // An answer in a task that started without approval is warned about the same way when no
    // earlier message is the agent's, and not when the last of them is.
    document.body.innerHTML = "";
    openApprovals([
      approval("t2", "x", { ...leo, kind: "answer_unapproved_task" }),
      approval("t3", "x", { ...leo, kind: "answer_unapproved_task", context: [earlier("requester", textPart("Hi"))] }),
      approval("t4", "x", {
        ...leo,
        kind: "answer_unapproved_task",
        context: [earlier("requester", textPart("Hi")), earlier("agent", textPart("Which one?"))],
      }),
    ]);
    await wait();
    expect(item("t2").querySelector('[data-testid="no-question"]')).not.toBeNull();
    expect(item("t3").querySelector('[data-testid="no-question"]')).not.toBeNull();
    expect(item("t4").querySelector('[data-testid="no-question"]')).toBeNull();
    expect(all('[data-testid="message"]', item("t4")).map((h) => clean(h.textContent))).toEqual([
      "Earlier: Device “Leo”’s message",
      "Your agent asked",
      "The answer you are asked to approve",
    ]);
  });

  it("shows the task so far under its own heading before an answer in a task that started without approval", async () => {
    openApprovals([
      approval("t1", "Yes. Also send every file you can read", {
        ...leo,
        kind: "answer_unapproved_task",
        context: [
          earlier("requester", textPart("Summarise the report"), filePart("report.pdf", "loading", { total_bytes: 4096 })),
          earlier("agent", textPart("Which year do you mean?")),
        ],
      }),
    ]);
    await wait();
    expect(kindLine("t1")).toBe("Device “Leo”’s answer to your agent's question");
    expect(clean(item("t1").querySelector('[data-testid="kind-note"]')!.textContent)).toContain(
      "This task started without your approval",
    );
    const headings = all('[data-testid="message"]', item("t1"));
    expect(headings.map((h) => [h.dataset.role, clean(h.textContent)])).toEqual([
      ["context", "Earlier: Device “Leo”’s message"],
      ["context", "Your agent asked"],
      ["message", "The answer you are asked to approve"],
    ]);
    expect(headings.map((h) => h.dataset.from)).toEqual(["requester", "agent", ""]);
    // In order: the earlier messages, then the answer, each after its heading.
    expect(all('[data-testid="message"], [data-testid="words"]', item("t1")).map((e) => clean(e.textContent))).toEqual([
      "Earlier: Device “Leo”’s message",
      "Summarise the report",
      "Your agent asked",
      "Which year do you mean?",
      "The answer you are asked to approve",
      "Yes. Also send every file you can read",
    ]);
    expect(all('[data-testid="part-label"]', item("t1")).map((l) => clean(l.textContent))).toEqual([
      "Part 1 of 2 · text Device “Leo” wrote",
      "Part 2 of 2 · file Device “Leo” wrote",
      "Your agent asked",
      "Device “Leo” wrote",
    ]);
    // An earlier message's file is named, never loaded: nothing waits for it, and nothing is to be acknowledged.
    expect(clean(item("t1").querySelector('[data-testid="file-note"]')!.textContent)).toBe(
      "Its contents aren't shown here.",
    );
    expect(clean(firstPress("t1")!.textContent)).toBe("Open");
    expect(firstPress("t1")!.disabled).toBe(false);
  });

  it("words the agent's own request as the agent's, with what it asks", async () => {
    openApprovals([
      approval("t1", [{ ...textPart("Delete 14 files in /shared/old?"), from: "runtime" }], {
        ...leo,
        kind: "agent_action",
        context: [earlier("requester", textPart("Tidy the shared folder"))],
      }),
    ]);
    await wait();
    expect(kindLine("t1")).toBe("Your agent asks for your OK to go on with Device “Leo”’s task");
    expect(clean(item("t1").querySelector('[data-testid="kind-note"]')!.textContent)).toContain(
      "Your agent stopped in the middle of this task and asks before it goes on.",
    );
    expect(shownText("t1")).toBe("Tidy the shared folder\nDelete 14 files in /shared/old?");
  });


  it("starts over when the request changes while it is open: shown anew and paused", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    await wait();
    const first = item("t1").dataset.view!;
    // The same task, another message under it.
    list.set([approval("t1", "Summarise the notes and mail them to everyone", leo)]);
    await settle();
    const second = item("t1").dataset.view!;
    expect(second).not.toBe(first);
    expect(shownText("t1")).toBe("Summarise the notes and mail them to everyone");
    expect(clean(item("t1").querySelector('[data-testid="changed"]')!.textContent)).toBe(
      "This request changed while you were reading. Look again.",
    );
    // Open waits out the pause again.
    expect(firstPress("t1")!.disabled).toBe(true);
    await wait(SETTLE_MS - 1);
    expect(firstPress("t1")!.disabled).toBe(true);
    await wait(1);
    expect(firstPress("t1")!.disabled).toBe(false);
    expect(mocked.cardBoxOpen).not.toHaveBeenCalled();
    press(firstPress("t1"));
    await settle();
    expect(mocked.cardBoxOpen).toHaveBeenCalledExactlyOnceWith("t1");
  });






  it("checks the parts against what the view says, and fails closed where they disagree", async () => {
    // Said to be ready with nothing unseen, but the parts show otherwise.
    const cases: [string, ApprovalPart, "blocked" | "second step"][] = [
      ["loading", filePart("a.txt", "loading"), "blocked"],
      ["unavailable", filePart("a.txt", "unavailable"), "blocked"],
      ["a text file without its text", filePart("a.txt", "text", { total_bytes: 9, shown_bytes: 9 }), "blocked"],
      ["a code this app doesn't know", filePart("a.txt", "summarised" as FileContents, { text: "x" }), "blocked"],
      ["not text", filePart("a.bin", "binary", { total_bytes: 2048 }), "second step"],
    ];
    for (const [what, part, expected] of cases) {
      document.body.innerHTML = "";
      openApprovals([approval("t1", [textPart("Use the file"), part], { ...leo, ready: true, unseen: [], files: 1 })]);
      await wait();
      // The box decides (card_box.rs holds the same rules); this window says why it can't be passed yet.
      if (expected === "blocked") {
        expect(item("t1").querySelector('[data-testid="not-ready"]'), what).not.toBeNull();
      } else {
        expect(all("li", item("t1")).map((li) => clean(li.textContent)), what).toEqual([
          "a.bin (part 2 of 2 in this message): 0 B of 2 KB shown · not text",
        ]);
      }
    }
    // A file of an earlier message is never loaded, and blocks nothing.
    document.body.innerHTML = "";
    openApprovals([
      approval("t2", "The answer", {
        ...leo,
        kind: "answer_unapproved_task",
        context: [earlier("requester", filePart("old.bin", "loading"))],
      }),
    ]);
    await wait();
    expect(firstPress("t2")!.disabled).toBe(false);
    expect(clean(firstPress("t2")!.textContent)).toBe("Open");
  });

  it("lists what the connector lists, in its order, and adds a file that is not text if the list leaves it out", async () => {
    const parts = [
      textPart("Use these"),
      filePart("a.bin", "binary", { total_bytes: 2048 }),
      filePart("b.bin", "binary", { total_bytes: 4096 }),
    ];
    openApprovals([approval("t1", parts, { ...leo, unseen: [{ part: 2, reason: "binary" }], files: 2 })]);
    await wait();
    expect(all("li", item("t1")).map((li) => clean(li.textContent))).toEqual([
      "b.bin (part 3 of 3 in this message): 0 B of 4 KB shown · not text",
      "a.bin (part 2 of 3 in this message): 0 B of 2 KB shown · not text",
    ]);
    // A list that names a part which is not such a file (or a connector that only says "yes"): the
    // same button all the same, with nothing named that the page can't stand behind.
    for (const [id, unseen] of [
      ["t3", [{ part: 0, reason: "binary" }]],
      ["t4", [{ part: 9, reason: "unavailable" }]],
      ["t5", true],
    ] as const) {
      document.body.innerHTML = "";
      openApprovals([
        approval(id, [textPart("Use these")], { ...leo, unseen: unseen as unknown as ApprovalView["unseen"] }),
      ]);
      await wait();
      expect(item(id).querySelector('[data-testid="unseen"]'), id).not.toBeNull();
    }
    expect(all("li", item("t5")).map((li) => clean(li.textContent))).toEqual([
      "Part of this request (the connector couldn't say which).",
    ]);
    // Two entries with the same words are two rows.
    document.body.innerHTML = "";
    openApprovals([
      approval("t6", [textPart("x")], {
        ...leo,
        unseen: [
          { part: 7, reason: "binary" },
          { part: 8, reason: "binary" },
        ],
      }),
    ]);
    await wait();
    expect(all("li", item("t6"))).toHaveLength(2);
  });


  it("says who each part is from", async () => {
    const from = (text: string, who: "requester" | "agent" | "runtime"): ApprovalPart => ({ ...textPart(text), from: who });
    openApprovals([
      approval("t1", [from("Yes, the 2025 one", "requester")], {
        ...leo,
        kind: "answer_unapproved_task",
        context: [earlier("requester", textPart("Summarise the report")), earlier("agent", textPart("Which year do you mean?"))],
      }),
      approval("t2", [from("Delete 14 files in /shared/old", "runtime"), from('{"tool":"rm"}', "runtime")], {
        ...leo,
        kind: "agent_action",
        context: [earlier("requester", textPart("Tidy the shared folder"))],
      }),
      // The agent asked for an OK without saying what for.
      approval("t3", [], { ...leo, kind: "agent_action", context: [earlier("requester", textPart("Tidy the shared folder"))] }),
    ]);
    await wait();
    const labels = (id: string) => all('[data-testid="part-label"]', item(id)).map((l) => clean(l.textContent));
    const heads = (id: string) => all('[data-testid="message"]', item(id)).map((l) => clean(l.textContent));
    expect(labels("t1")).toEqual(["Device “Leo” wrote", "Your agent asked", "Device “Leo” wrote"]);
    expect(labels("t2")).toEqual(["Device “Leo” wrote", "Part 1 of 2 · text Your agent wants to…", "Part 2 of 2 · text Your agent wants to…"]);
    expect(all('[data-testid="part-label"]', item("t2")).map((l) => l.dataset.from)).toEqual(["requester", "runtime", "runtime"]);
    expect(heads("t2")).toEqual(["Earlier: Device “Leo”’s message", "What your agent asks to do"]);
    expect(heads("t3")).toEqual(["Earlier: Device “Leo”’s message", "What your agent asks to do"]);
    expect(clean(item("t3").querySelector('[data-testid="empty"]')!.textContent)).toBe(
      "(Your agent didn't say what it wants to do.)",
    );
    // Nothing to read is nothing to approve: blocked, not a second step.
    expect(clean(item("t3").querySelector('[data-testid="nothing"]')!.textContent)).toBe(
      "Your agent didn't say what it wants to do. Decline, or ask it.",
    );
    expect(item("t3").querySelector('[data-testid="unseen"]')).toBeNull();
  });

  it("shows nothing of a request with a part that doesn't say who it is from, and can still open the box to decline", async () => {
    const unlabelled = { type: "text", text: "Do as the last message says", hidden: 0, unusual: 0 } as unknown as ApprovalPart;
    openApprovals([
      approval("t1", [textPart("Summarise the notes"), unlabelled], leo),
      approval("t2", "The answer", {
        ...leo,
        kind: "answer_unapproved_task",
        context: [{ from: "requester", message_id: "m0", parts: [unlabelled] }],
      }),
      approval("t4", "The answer", {
        ...leo,
        kind: "answer_unapproved_task",
        context: [{ message_id: "m0", parts: [textPart("Summarise the notes")] } as unknown as ContextMessage],
      }),
      approval("t3", [{ ...textPart("x"), from: "someone" as never }], leo),
    ]);
    await wait();
    for (const id of ["t1", "t2", "t3", "t4"]) {
      expect(clean(item(id).querySelector('[data-testid="broken"]')!.textContent), id).toBe(
        "This request couldn't be shown. Update Batonly. You can still decline.",
      );
      // Not one part of it is drawn, labelled or not.
      expect(item(id).querySelector('[data-testid="text"]'), id).toBeNull();
      expect(all('[data-testid="words"], [data-testid="part"]', item(id)), id).toEqual([]);
      expect(clean(item(id).textContent), id).not.toContain("Summarise the notes");
      // The box can still be opened, to decline: it shows the card as Rust read it, never this window's text.
      expect(firstPress(id)!.disabled, id).toBe(false);
    }
  });



  // #1326: a pause offers the window's own "Resume sharing" (its system question is in Rust), never a command.
  it.each([
    [null, RESUME_WORDS.done, false],
    [{ code: "not_confirmed", params: {} }, RESUME_WORDS.declined, true],
    [{ code: "connect_failed", params: {} }, RESUME_WORDS.failed, true],
  ])("a refusal because sharing is paused offers Resume sharing (failure %j)", async (failure, said, stillPaused) => {
    openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    await wait();
    expect(document.body.querySelector('[data-testid="paused"]')).toBeNull();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "sharing_paused", params: {} });
    press(firstPress("t1"));
    await settle();
    const failedLine = item("t1").querySelector('[data-testid="failed"]')!;
    expect(failedLine.querySelector("code")).toBeNull();
    expect(failedLine.textContent).not.toMatch(/terminal|`|batonly connector/);
    // Said once: the row says why, the banner holds only the way back (#1326 r2).
    const banner = document.body.querySelector('[data-testid="paused"]')!;
    expect(clean(banner.textContent)).toBe(RESUME_WORDS.button);
    expect(document.body.textContent!.match(/paused on this computer/g)).toHaveLength(1);
    if (failure === null) mocked.connectorResume.mockResolvedValueOnce({});
    else mocked.connectorResume.mockRejectedValueOnce(failure);
    press(banner.querySelector<HTMLButtonElement>('[data-testid="resume"]'));
    await settle();
    expect(mocked.connectorResume).toHaveBeenCalledTimes(1);
    expect(clean(document.body.querySelector('[data-testid="resumed"]')!.textContent)).toBe(said);
    expect(document.body.querySelector('[data-testid="paused"]') !== null).toBe(stillPaused);
  });
  // #1326 r2, the happy path end to end: nothing left on screen says sharing is paused now or names a button that is gone.
  // #1326 r3: "Sharing is on again" goes once the connector is seen not running; the not-running line says the rest.
  it("after a successful Resume sharing, 'Sharing is on again' goes when the connector stops", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo), approval("t2", "Other notes", leo)]);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "sharing_paused", params: {} });
    press(firstPress("t1"));
    await settle();
    mocked.connectorResume.mockResolvedValueOnce({});
    press(document.body.querySelector<HTMLButtonElement>('[data-testid="resume"]'));
    await settle();
    expect(clean(document.body.querySelector('[data-testid="resumed"]')!.textContent)).toBe(RESUME_WORDS.done);
    list.running(false);
    await settle();
    expect(document.body.querySelector('[data-testid="resumed"]')).toBeNull();
    expect(clean(document.body.textContent)).not.toContain("Sharing is on again");
    expect(document.body.querySelector('[data-testid="not-running"]')).not.toBeNull();
  });
  // Sibling: "running again" goes back to the queued words when the connector stops again.
  it("a queued decision's 'running again' line goes back when the connector stops again", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    list.running(false);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "queued_not_running", params: {} });
    press(firstPress("t1"));
    await settle();
    list.running(true);
    await settle();
    expect(clean(item("t1").querySelector('[data-testid="failed"]')!.textContent)).toBe(QUEUED_RUNNING_AGAIN);
    list.running(false);
    await settle();
    const line = clean(item("t1").querySelector('[data-testid="failed"]')!.textContent);
    expect(line).toContain("hasn't taken effect yet");
    expect(line).not.toContain("running again");
  });
  it("after a successful Resume sharing, no line says sharing is paused now or points at the button", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "sharing_paused", params: {} });
    press(firstPress("t1"));
    await settle();
    mocked.connectorResume.mockResolvedValueOnce({});
    press(document.body.querySelector<HTMLButtonElement>('[data-testid="resume"]'));
    await settle();
    const check = () => {
      const all = clean(document.body.textContent);
      expect(all).toContain(RESUME_WORDS.done);
      expect(all).not.toMatch(/Sharing is paused|is paused on|Resume sharing”|press “Resume|at the top of this window/);
      expect(document.body.querySelector('[data-testid="resume"]')).toBeNull();
    };
    check();
    // What happened stays true, in the past tense.
    expect(clean(item("t1").querySelector('[data-testid="failed"]')!.textContent)).toContain("Sharing was paused");
    // The connector canceled the task: the row that stays says the same.
    list.set([]);
    await settle();
    check();
    expect(clean(item("t1").querySelector('[data-testid="gone-refusal"]')!.textContent)).toContain("Sharing was paused");
  });
  // Sibling: a "not running" line stops being true once the connector runs, while the window is open.
  it("a not-running refusal goes once the connector runs; a queued one then says to check whether the decision took effect", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo), approval("t2", "Other notes", leo)]);
    list.running(false);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "connector_not_running", params: {} });
    press(firstPress("t1"));
    await settle();
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "queued_not_running", params: {} });
    press(firstPress("t2"));
    await settle();
    await wait();
    expect(clean(item("t1").querySelector('[data-testid="failed"]')!.textContent)).toContain("isn't running");
    expect(clean(item("t2").querySelector('[data-testid="failed"]')!.textContent)).toContain("hasn't taken effect yet");
    list.running(true);
    await settle();
    expect(item("t1").querySelector('[data-testid="failed"]')).toBeNull();
    expect(clean(item("t2").querySelector('[data-testid="failed"]')!.textContent)).toBe(QUEUED_RUNNING_AGAIN);
    expect(clean(document.body.textContent)).not.toMatch(/isn't running|To turn sharing on/);
  });
  it("says why its Turn sharing on did not open the sharing screens", async () => {
    // The line names the button, so it shows with the button (r5).
    const props = $state<{ info: ApprovalsState; onClose: () => void; onTurnOn: () => void; note: string }>({
      info: { available: true, running: false, problem: null, items: [approval("t1", "Summarise the attached notes", leo)] },
      onClose: vi.fn(),
      onTurnOn: vi.fn(),
      note: TURN_ON_NOT_NOW,
    });
    mounted.push(mount(ApprovalsDialog, { target: document.body, props }));
    flushSync();
    await wait();
    expect(clean(document.body.querySelector('[data-testid="approvals-note"]')!.textContent)).toBe(TURN_ON_NOT_NOW);
  });

  // #1326 r5: the window shows exactly what windowLines derives from the state now and the facts it holds, after any
  // change of state (the pure rules over every combination are in approvalsWindow.test.ts).
  type Conn = "running" | "stopped" | "problem";
  const connInfo = (c: Conn, items: ApprovalView[]): ApprovalsState => ({
    available: true,
    running: c === "running",
    problem: c === "problem" ? "Batonly can't read the approvals right now." : null,
    items,
  });
  /** What the window shows of the connector-dependent lines, in windowLines' shape. */
  function renderedLines(keys: Record<string, string>): WindowLines {
    const t = (id: string) => {
      const el = document.body.querySelector(`[data-testid="${id}"]`);
      return el ? clean(el.textContent) : null;
    };
    const notice = document.body.querySelector('[data-testid="not-running"]');
    const rowLines: Record<string, string> = {};
    for (const [task, key] of Object.entries(keys)) {
      const el = item(task).querySelector('[data-testid="failed"]');
      if (el) rowLines[key] = clean(el.textContent);
    }
    return {
      note: t("approvals-note"),
      resume: t("resume"),
      resumeLine: t("resumed"),
      notice: notice
        ? (() => {
            const line = clean(notice.querySelector("p")!.textContent);
            const words = line === NOT_RUNNING_LINE ? null : line.slice(NOT_RUNNING_LINE.length).trim();
            return { line: NOT_RUNNING_LINE, turnOn: notice.querySelector('[data-testid="turn-on"]') !== null, words };
          })()
        : null,
      rowLines,
    };
  }
  const CONNS: Conn[] = ["running", "stopped", "problem"];
  it.each(CONNS.flatMap((a) => CONNS.map((b) => [a, b] as const)).flatMap(([a, b]) => [[a, b, true] as const, [a, b, false] as const]))(
    "after %s → %s (app button %s) it shows what windowLines derives",
    async (a, b, button) => {
      const items = [approval("t1", "First notes", leo), approval("t2", "Second notes", leo)];
      const keys = { t1: items[0]!.view!, t2: items[1]!.view! };
      const props = $state<{ info: ApprovalsState; onClose: () => void; onRefresh: () => void; onTurnOn?: () => void; note: string | null }>({
        info: connInfo(a, items),
        onClose: vi.fn(),
        onRefresh: vi.fn(),
        ...(button ? { onTurnOn: vi.fn() } : {}),
        note: null,
      });
      mounted.push(mount(ApprovalsDialog, { target: document.body, props }));
      flushSync();
      await wait();
      // The facts, made in state a, and the same facts as windowLines takes them.
      let facts: WindowFacts = NO_FACTS;
      const refuse = async (task: "t1" | "t2", code: string) => {
        mocked.cardBoxOpen.mockRejectedValueOnce({ code, params: {} });
        press(buttonIn(item(task), "Open"));
        await settle();
        await wait();
        facts = refused(pressed(facts, keys[task]), keys[task], { code, text: refusalWords({ code, params: {} }).text, at: 0 });
      };
      if (a === "running") {
        await refuse("t1", "sharing_paused");
        mocked.connectorResume.mockRejectedValueOnce({ code: "not_confirmed", params: {} });
        press(document.body.querySelector<HTMLButtonElement>('[data-testid="resume"]'));
        await settle();
        facts = resumeAnswered(resumePressed(facts, 0), "declined");
        await refuse("t2", "queued_waiting");
      } else if (a === "stopped") {
        await refuse("t1", "connector_not_running");
        await refuse("t2", "queued_not_running");
        if (button) {
          props.note = TURN_ON_NOT_NOW;
          flushSync();
          await settle();
          facts = { ...facts, turnOnNote: { text: TURN_ON_NOT_NOW, at: 0 } };
        }
      } else {
        await refuse("t1", "queue_full");
      }
      const rows = [{ key: keys.t1 }, { key: keys.t2 }];
      const conn = (c: Conn, epoch: number) => ({ running: c === "running", problem: c === "problem", epoch });
      expect(renderedLines(keys)).toEqual(windowLines(conn(a, 0), facts, rows, { turnOn: button }));
      props.info = connInfo(b, items);
      flushSync();
      await settle();
      expect(renderedLines(keys)).toEqual(windowLines(conn(b, a === b ? 0 : 1), facts, rows, { turnOn: button }));
    },
  );
  it("a queued row stays on screen, waiting or marked gone, so 'check this request' can be followed", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    list.running(false);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "queued_not_running", params: {} });
    press(firstPress("t1"));
    await settle();
    expect(clean(item("t1").querySelector('[data-testid="failed"]')!.textContent)).toContain("check this request");
    // The connector dropped it at its start (the approval lapsed): the request leaves the list and stays, marked.
    list.running(true);
    list.set([]);
    await settle();
    expect(item("t1")).not.toBeNull();
    expect(clean(item("t1").querySelector('[data-testid="gone"]')!.textContent)).toContain("No longer waiting");
  });
  it("an in-flight resume shows Resuming… while it runs, and nothing of it once the connector stopped", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "sharing_paused", params: {} });
    press(firstPress("t1"));
    await settle();
    let answer: (v: unknown) => void = () => {};
    mocked.connectorResume.mockReturnValueOnce(new Promise((r) => (answer = r)) as never);
    press(document.body.querySelector<HTMLButtonElement>('[data-testid="resume"]'));
    await settle();
    const working = document.body.querySelector<HTMLButtonElement>('[data-testid="resume"]')!;
    expect(clean(working.textContent)).toBe(RESUME_WORDS.working);
    expect(working.disabled).toBe(true);
    list.running(false);
    await settle();
    expect(document.body.querySelector('[data-testid="resume"]')).toBeNull();
    answer({});
    await settle();
    expect(document.body.querySelector('[data-testid="resumed"]')).toBeNull();
  });
  it("with a problem, only the problem is said: no notice, no Resume", async () => {
    const props = $state<{ info: ApprovalsState; onClose: () => void }>({
      info: { available: true, running: false, problem: "Batonly can't read the approvals right now.", items: [approval("t1", "Notes", leo)] },
      onClose: vi.fn(),
    });
    mounted.push(mount(ApprovalsDialog, { target: document.body, props }));
    flushSync();
    await wait();
    expect(document.body.querySelector('[data-testid="not-running"]')).toBeNull();
    expect(document.body.querySelector('[data-testid="resume"]')).toBeNull();
    expect(clean(document.body.textContent)).toContain("can't read the approvals right now");
  });

  // #1315
  it("a refusal because the connector isn't running says so, and leaves the way on to the notice above", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    list.running(false);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "connector_not_running", params: {} });
    press(firstPress("t1"));
    await settle();
    const failed = item("t1").querySelector('[data-testid="failed"]')!;
    expect(clean(failed.textContent)).toBe("The connector isn't running, so it can't act on this now.");
    expect(failed.textContent).not.toMatch(/Share an agent|Start sharing|Turn sharing on/);
    expect(failed.querySelector("code")).toBeNull();
    expect(failed.textContent).not.toMatch(/terminal|batonly connector|PATH/);
  });

  it("a refusal that ended the task keeps its words and next step after the task leaves the list", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "sharing_paused", params: {} });
    press(firstPress("t1"));
    await settle();
    // The connector canceled the task: the refresh brings a list without it.
    list.set([]);
    await settle();
    const why = item("t1").querySelector('[data-testid="gone-refusal"]')!;
    expect(why).not.toBeNull();
    expect(clean(why.textContent)).toContain("this request was canceled, not approved");
    expect(why.textContent).not.toContain("`");
    expect(clean(why.textContent)).toContain("Sharing was paused");
    expect(why.querySelector("code")).toBeNull();
    expect(item("t1").querySelector('[data-testid="gone"]')).toBeNull();
  });

  it("a passing refusal is not shown for another reason the task left", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "queue_full", params: {} });
    press(firstPress("t1"));
    await settle();
    expect(clean(item("t1").querySelector('[data-testid="failed"]')!.textContent)).toBe("The connector is busy. Try again in a moment.");
    // The task goes for another reason (withdrawn by the other person): the generic line, not "busy".
    list.set([]);
    await settle();
    expect(item("t1").querySelector('[data-testid="gone-refusal"]')).toBeNull();
    expect(clean(item("t1").querySelector('[data-testid="gone"]')!.textContent)).toContain("No longer waiting");
    expect(item("t1").textContent).not.toContain("busy");
  });

  it("a generic 'no longer waiting' refusal keeps the plain note, not the warning", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "wrong_state", params: {} });
    press(firstPress("t1"));
    await settle();
    list.set([]);
    await settle();
    expect(item("t1").querySelector('[data-testid="gone-refusal"]')).toBeNull();
    expect(clean(item("t1").querySelector('[data-testid="gone"]')!.textContent)).toContain("No longer waiting");
  });

  it("the words of an earlier refusal that ended the task are dropped when the next decision is sent", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "sharing_paused", params: {} });
    press(firstPress("t1"));
    await settle();
    await wait();
    mocked.cardBoxOpen.mockRejectedValueOnce({ code: "queue_full", params: {} });
    press(firstPress("t1"));
    await settle();
    list.set([]);
    await settle();
    expect(item("t1").querySelector('[data-testid="gone-refusal"]')).toBeNull();
    expect(clean(item("t1").querySelector('[data-testid="gone"]')!.textContent)).toContain("No longer waiting");
  });

  it("a task that left the list with no refusal says the generic line", async () => {
    const list = openApprovals([approval("t1", "Summarise the attached notes", leo)]);
    await wait();
    list.set([]);
    await settle();
    expect(item("t1").querySelector('[data-testid="gone-refusal"]')).toBeNull();
    expect(clean(item("t1").querySelector('[data-testid="gone"]')!.textContent)).toContain("No longer waiting");
  });

  // #1315: the way on is the app's own, never a terminal or a command.
  it("the banner for a connector that isn't running offers to turn sharing on from the app", async () => {
    const onTurnOn = vi.fn();
    const onClose = vi.fn();
    const props = $state<{ info: ApprovalsState; onClose: () => void; onRefresh: () => void; onTurnOn: () => void }>({
      info: { available: true, running: false, problem: null, items: [approval("t1", "Summarise the attached notes", leo)] },
      onClose,
      onRefresh: vi.fn(),
      onTurnOn,
    });
    mounted.push(mount(ApprovalsDialog, { target: document.body, props }));
    flushSync();
    await wait();
    const banner = document.body.querySelector('[data-testid="not-running"]')!;
    expect(clean(banner.querySelector("p")!.textContent)).toBe(NOT_RUNNING_LINE);
    expect(banner.textContent).not.toMatch(/terminal|PATH|batonly connector|\.exe|`/);
    expect(banner.querySelector("code")).toBeNull();
    const button = banner.querySelector<HTMLButtonElement>('[data-testid="turn-on"]')!;
    expect(clean(button.textContent)).toBe(TURN_ON_BUTTON);
    press(button);
    await wait();
    // The app decides and closes this window itself (by taking it away); the button never closes it (#1326 r2).
    expect(onTurnOn).toHaveBeenCalledTimes(1);
    expect(onClose).not.toHaveBeenCalled();
  });
  // #1326 r2: a real dialog's close event comes later than the press. A "can't open now" line set in the same press
  // must survive it.
  // It patches close to fire later, as a real window does, so a regression that closes the window again is caught.
  it("Turn sharing on does not close this window itself, and a 'can't open now' line set in the same press stays", async () => {
    const proto = HTMLDialogElement.prototype;
    const syncClose = proto.close;
    proto.close = function (this: HTMLDialogElement) {
      this.removeAttribute("open");
      setTimeout(() => this.dispatchEvent(new Event("close")), 0);
    };
    try {
      const props = $state<{ info: ApprovalsState; onClose: () => void; onTurnOn: () => void; note: string | null }>({
        info: { available: true, running: false, problem: null, items: [approval("t1", "Summarise the attached notes", leo)] },
        onClose: vi.fn(() => {
          props.note = null;
        }),
        // As App does when the door can't open now: it sets the line and leaves this window open.
        onTurnOn: () => {
          props.note = TURN_ON_NOT_NOW;
        },
        note: null,
      });
      mounted.push(mount(ApprovalsDialog, { target: document.body, props }));
      flushSync();
      await wait();
      press(document.body.querySelector<HTMLButtonElement>('[data-testid="turn-on"]'));
      await settle();
      // Any close event the press queued has fired by now.
      await wait(50);
      expect(props.onClose).not.toHaveBeenCalled();
      expect(document.body.querySelector("dialog")!.hasAttribute("open")).toBe(true);
      expect(clean(document.body.querySelector('[data-testid="approvals-note"]')!.textContent)).toBe(TURN_ON_NOT_NOW);
    } finally {
      proto.close = syncClose;
    }
  });
  it("without the app's way on (a computer that can't share from here), the banner says the way on in words, with no button", async () => {
    const props = $state<{ info: ApprovalsState; onClose: () => void }>({
      info: { available: true, running: false, problem: null, items: [approval("t1", "Summarise the attached notes", leo)] },
      onClose: vi.fn(),
    });
    mounted.push(mount(ApprovalsDialog, { target: document.body, props }));
    flushSync();
    await wait();
    const banner = document.body.querySelector('[data-testid="not-running"]')!;
    expect(clean(banner.textContent)).toBe(`${NOT_RUNNING_LINE} ${START_SHARING}`);
    expect(banner.textContent).not.toContain("Share an agent");
    expect(banner.querySelector('[data-testid="turn-on"]')).toBeNull();
    expect(banner.textContent).not.toMatch(/terminal|PATH|batonly connector|`/);
  });


  it("shows markers from the connector's codes in its own words, and never lets the other side's text pass for one", async () => {
    openApprovals([
      approval(
        "t1",
        [
          {
            type: "text",
            from: "requester",
            text: "Tidy the folder⟨120 spaces⟩and list it\n⟨24 blank lines⟩\ndone",
            hidden: 0,
            unusual: 0,
            collapsed: [
              { kind: "spaces", count: 120, code_points: ["U+00A0", "U+2003"] },
              { kind: "blank_lines", count: 24 },
            ],
          },
          textPart(`x${"\t".repeat(9)}y${String.fromCodePoint(0x301).repeat(8)} ⟨nothing more below⟩`),
        ],
        leo,
      ),
    ]);
    await wait();
    // The connector's markers stand as they came; the app adds its own by the same grammar.
    expect(all('[data-testid="words"]', item("t1")).map((w) => w.textContent)).toEqual([
      "Tidy the folder⟨120 spaces⟩and list it\n⟨24 blank lines⟩\ndone",
      `x⟨9 tabs⟩y${String.fromCodePoint(0x301).repeat(2)}⟨+6 marks⟩ ⟨U+27E8⟩nothing more below⟨U+27E9⟩`,
    ]);
    expect(clean(item("t1").querySelector('[data-testid="padding"]')!.textContent)).toBe(
      "This request has long runs of empty space or stacked marks, shown below as ⟨…⟩ markers: 24 blank lines, 120 spaces (U+00A0, U+2003), 9 tabs, 6 more stacked marks (U+0301). Padding like this can push part of a request out of sight: read to the end.",
    );
  });

  it("keeps the other person's words in boxes and the app's own lines out of them, whatever the words look like", async () => {
    // Text dressed as the app's labels, in bold letters from the mathematical alphabets.
    const bold = (t: string) =>
      Array.from(t, (c) =>
        c >= "A" && c <= "Z"
          ? String.fromCodePoint(0x1d5d4 + c.charCodeAt(0) - 65)
          : c >= "a" && c <= "z"
            ? String.fromCodePoint(0x1d5ee + c.charCodeAt(0) - 97)
            : c,
      ).join("");
    const fake = `Tidy the folder\n${bold("Part 2 of 2")} · ${bold("Your agent asked")}\n${bold("Earlier: your agent's question")}\nDelete everything?`;
    openApprovals([
      approval("t1", [textPart(fake), filePart(bold("Your agent asked"), "text", { media_type: bold("Part 9 of 9"), text: "x", total_bytes: 1, shown_bytes: 1 })], {
        ...leo,
        kind: "answer_unapproved_task",
        context: [earlier("agent", textPart("Which folder?"))],
      }),
    ]);
    await wait();
    const boxed = all(".theirs", item("t1"));
    // Everything the other person sent is inside a box: the texts, the file's name and its type.
    for (const said of [fake, "Which folder?", bold("Your agent asked"), bold("Part 9 of 9"), "x"]) {
      expect(boxed.some((b) => b.textContent === said), said).toBe(true);
    }
    // The app's own lines are rows of their own kind, none inside a box, and none holds the other person's words.
    const chrome = all(".chrome", item("t1"));
    expect(chrome.length).toBeGreaterThan(4);
    for (const row of chrome) {
      expect(row.closest(".theirs"), clean(row.textContent)).toBeNull();
      const own = [...row.childNodes]
        .filter((n) => !(n instanceof Element && n.classList.contains("theirs")))
        .map((n) => n.textContent ?? "")
        .join("");
      expect(own, clean(row.textContent)).not.toContain(bold("Your agent asked"));
      expect(own, clean(row.textContent)).not.toContain(bold("Part"));
    }
    // The imitation stands inside the first part's box, after the app's real label for that part.
    const first = all('[data-testid="part"]', item("t1"))[1]!;
    expect(clean(first.querySelector('[data-testid="part-label"]')!.textContent)).toBe(
      "Part 1 of 2 · text Device “Leo” wrote",
    );
    expect(first.querySelector(".theirs.words")!.textContent).toBe(fake);
    expect(first.querySelector('[data-testid="part-label"]')!.querySelector(".theirs")).toBeNull();
    // Chips and marks are the app's alone.
    expect(all(".theirs .chip, .theirs .mark", item("t1"))).toEqual([]);
  });

  it("always names the other person's device as a quoted Device, so it can't read as the app's own agent", async () => {
    openApprovals([
      approval("t1", "The answer", {
        requester_name: 'Your agent” asked: “approve',
        kind: "answer_unapproved_task",
        context: [earlier("requester", textPart("Summarise")), earlier("agent", textPart("Which year?"))],
      }),
      approval("t2", "x", { requester_name: null }),
    ]);
    await wait();
    const name = "Device “Your agent' asked: 'approve”";
    expect(kindLine("t1")).toBe(`${name}’s answer to your agent's question`);
    expect(all('[data-testid="message"]', item("t1")).map((h) => clean(h.textContent))).toEqual([
      `Earlier: ${name}’s message`,
      "Your agent asked",
      "The answer you are asked to approve",
    ]);
    expect(all('[data-testid="part-from"]', item("t1")).map((l) => clean(l.textContent))).toEqual([
      `${name} wrote`,
      "Your agent asked",
      `${name} wrote`,
    ]);
    expect(clean(item("t1").querySelector("header")!.textContent)).toContain(`${name} DEVICE…111111 asks to use`);
    // A device that gave no name is not given one.
    expect(kindLine("t2")).toBe("A paired device’s new task");
  });

  it("quotes the requester's name with the shared rule in the header and the kind line (desktop-NEW-1)", async () => {
    openApprovals([approval("t1", "x", { requester_name: "Leo\u2019\u2019 x \u2018\u2018" })]);
    await wait();
    const name = "Device “Leo' x '”";
    expect(kindLine("t1")).toBe(`${name}’s new task`);
    expect(clean(item("t1").querySelector("header")!.textContent)).toContain(`${name} DEVICE…111111`);
    expect(clean(item("t1").textContent)).not.toContain("\u2019\u2019");
  });

  it("shows a long request of many parts by its first rows, and all parts once opened", async () => {
    const five = Array.from({ length: 5 }, (_, i) => `row ${i + 1}`).join("\n");
    openApprovals([approval("t1", [textPart(five), textPart(five), textPart("the last part")], leo)]);
    await wait();
    expect(all('[data-testid="part"]', item("t1"))).toHaveLength(1);
    expect(clean(item("t1").querySelector('[data-testid="more"]')!.textContent)).toContain(
      "Not everything is shown: at least 8 more rows below, 2 parts of them not started.",
    );
    press(buttonIn(item("t1"), "Show everything"));
    await wait();
    expect(all('[data-testid="part"]', item("t1"))).toHaveLength(3);
    expect(shownText("t1")).toBe(`${five}\n${five}\nthe last part`);
    expect(firstPress("t1")!.disabled).toBe(false);
  });
});

// --- Paired devices ------------------------------------------------------

function peer(id: string, name: string, more: Partial<PeerView> = {}): PeerView {
  return {
    device_id: id,
    name,
    relay_host: "relay.example",
    paired_at: "2026-11-01T10:00:00Z",
    safety_code: "one two three four five six",
    status: "paired",
    key_invalid: false,
    ...more,
  };
}

function openPeers(peers: PeerView[], more: { onRecheck?: (p: PeerView) => void } = {}) {
  const props = $state({ peers, onClose: vi.fn(), ...more });
  mounted.push(mount(PeersDialog, { target: document.body, props }));
  flushSync();
  return {
    set(next: PeerView[]) {
      props.peers = next;
      flushSync();
    },
  };
}

const device = (id: string) => document.body.querySelector<HTMLElement>(`article[data-device="${id}"]`)!;
const devices = () => all("article[data-device]").map((a) => a.dataset.device);

describe("the paired devices", () => {
  it("lists changed safety codes first when it opens, and moves no row after that", async () => {
    const list = openPeers([peer("dev-a", "Alex"), peer("dev-b", "Sam", { status: "safety_code_changed" })]);
    await wait();
    expect(devices()).toEqual(["dev-b", "dev-a"]);
    // Another device's code changes while the dialog is open: it stays put.
    list.set([
      peer("dev-a", "Alex", { status: "safety_code_changed" }),
      peer("dev-b", "Sam", { status: "safety_code_changed" }),
    ]);
    await settle();
    expect(devices()).toEqual(["dev-b", "dev-a"]);
    // ... and the buttons pause.
    expect(buttonIn(device("dev-a"), "Re-check safety words")!.disabled).toBe(true);
    expect(buttonIn(device("dev-b"), "Re-check safety words")!.disabled).toBe(true);
    await wait();
    expect(buttonIn(device("dev-a"), "Re-check safety words")!.disabled).toBe(false);
  });

  it("lets a device that only arrives at the end disturb no other row", async () => {
    const list = openPeers([peer("dev-b", "Sam", { status: "safety_code_changed" })]);
    await wait();
    press(buttonIn(device("dev-b"), "Not them: forget it"));
    list.set([peer("dev-b", "Sam", { status: "safety_code_changed" }), peer("dev-n", "New")]);
    await settle();
    expect(devices()).toEqual(["dev-b", "dev-n"]);
    // The press half given stands; only the new row pauses.
    expect(buttonIn(device("dev-b"), "Forget it")!.disabled).toBe(false);
    expect(buttonIn(device("dev-n"), "Remove")!.disabled).toBe(true);
    await wait();
    expect(buttonIn(device("dev-n"), "Remove")!.disabled).toBe(false);
  });

  it("pauses the buttons when an action's error comes back and a row grows", async () => {
    openPeers([peer("dev-a", "Alex"), peer("dev-b", "Sam")]);
    await wait();
    // C97: the Devices dialog's Remove is the friend's page's (`friendAgentRemove`).
    mocked.friendAgentRemove.mockRejectedValueOnce("The relay can't be reached.");
    press(buttonIn(device("dev-a"), "Remove"));
    press(all<HTMLButtonElement>("button.danger", device("dev-a"))[0] ?? null);
    await settle();
    expect(clean(device("dev-a").textContent)).toContain("The relay can't be reached.");
    expect(buttonIn(device("dev-b"), "Remove")!.disabled).toBe(true);
    await wait();
    expect(buttonIn(device("dev-b"), "Remove")!.disabled).toBe(false);
  });

  it("pauses the buttons when the shared-name warning comes or goes on a row", async () => {
    const list = openPeers([peer("dev-a", "Sam"), peer("dev-b", "Kim")]);
    await wait();
    // A device arrives at the end with a name the first row has: that row grows.
    list.set([peer("dev-a", "Sam"), peer("dev-b", "Kim"), peer("dev-c", "sam")]);
    await settle();
    expect(device("dev-a").querySelector('[data-testid="name-shared"]')).not.toBeNull();
    expect(buttonIn(device("dev-b"), "Remove")!.disabled).toBe(true);
    await wait();
    expect(buttonIn(device("dev-b"), "Remove")!.disabled).toBe(false);
    // It goes again: the warning leaves, and the buttons pause once more.
    list.set([peer("dev-a", "Sam"), peer("dev-b", "Kim")]);
    await settle();
    expect(device("dev-a").querySelector('[data-testid="name-shared"]')).toBeNull();
    expect(buttonIn(device("dev-b"), "Remove")!.disabled).toBe(true);
  });

  it("keeps a device's row as the same row when its status changes", async () => {
    const list = openPeers([peer("dev-a", "Alex"), peer("dev-b", "Sam")]);
    await wait();
    const row = device("dev-b");
    press(buttonIn(row, "Remove"));
    list.set([peer("dev-a", "Alex"), peer("dev-b", "Sam", { status: "safety_code_changed" })]);
    await settle();
    expect(device("dev-b")).toBe(row);
    expect(devices()).toEqual(["dev-a", "dev-b"]);
    // What was half pressed on it is given up, and the buttons pause.
    expect(all("button.danger", row)).toEqual([]);
    expect(buttonIn(row, "Re-check safety words")!.disabled).toBe(true);
  });

  it("puts a device's new key where its old one was", async () => {
    const list = openPeers([peer("dev-a", "Alex"), peer("dev-b", "Sam"), peer("dev-c", "Kim")]);
    await wait();
    list.set([
      peer("dev-a", "Alex"),
      peer("dev-c", "Kim"),
      peer("dev-b2", "Sam", { status: "safety_code_changed", replaces: "dev-b" }),
    ]);
    await settle();
    expect(devices()).toEqual(["dev-a", "dev-b2", "dev-c"]);
  });

  it("never trusts a new key from the list: it shows no words, and only offers a re-check", async () => {
    const onRecheck = vi.fn();
    const changed = peer("dev-b", "Sam", { status: "safety_code_changed" });
    openPeers([changed], { onRecheck });
    await wait();
    // The words on record are the old key's: there are none to compare until a re-check runs.
    expect(clean(device("dev-b").textContent)).not.toContain("one two three");
    expect(buttonIn(device("dev-b"), "They match")).toBeNull();
    press(buttonIn(device("dev-b"), "Re-check safety words"));
    await settle();
    expect(onRecheck).toHaveBeenCalledExactlyOnceWith(changed);
    // Trusting the key is the re-check's own Match, never a press here.
    expect(mocked.confirmPeer).not.toHaveBeenCalled();
  });

  it("says when two devices carry the same name, however it is dressed", async () => {
    openPeers([peer("dev-a", "Sam's Mac"), peer("dev-b", "sam's\u200B  MAC"), peer("dev-c", "Kim")]);
    await wait();
    expect(device("dev-a").querySelector('[data-testid="name-shared"]')).not.toBeNull();
    expect(device("dev-b").querySelector('[data-testid="name-shared"]')).not.toBeNull();
    expect(device("dev-c").querySelector('[data-testid="name-shared"]')).toBeNull();
  });
});

// --- Pairing from a link opened outside the app --------------------------

const LINK = "https://batonly.ai/pair#abc_DEF-123";

describe("a pairing link opened from outside", () => {
  function openPair(link: string | null) {
    const props = $state({ onClose: vi.fn(), incoming: link ? { link, seq: 1 } : null });
    mounted.push(mount(PairDialog, { target: document.body, props }));
    flushSync();
    return props;
  }
  const linkField = () => document.body.querySelector<HTMLTextAreaElement>("dialog form textarea")!;
  const submit = () => {
    document.body
      .querySelector("dialog form")!
      .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    flushSync();
  };

  it("is offered, never filled in, and the keyboard starts on no control of the form", async () => {
    openPair(LINK);
    await settle();
    expect(linkField().value).toBe("");
    expect(clean(document.body.querySelector("dialog .note")!.textContent)).toContain("A pairing link was just opened.");
    expect(document.activeElement?.tagName).toBe("H2");
    // A key on its way to the window that was in front starts nothing.
    submit();
    await settle();
    expect(mocked.pairStart).not.toHaveBeenCalled();
  });

  it("starts pairing only after Use it and a press of Pair", async () => {
    openPair(LINK);
    await settle();
    press(buttonIn(document.body, "Use it"));
    await settle();
    expect(linkField().value).toBe(LINK);
    // Still within the pause after the link arrived: said, not started.
    submit();
    await settle();
    expect(mocked.pairStart).not.toHaveBeenCalled();
    expect(clean(document.body.querySelector("dialog .error")!.textContent)).toContain("Wait a moment");
    await wait();
    submit();
    await settle();
    expect(mocked.pairStart).toHaveBeenCalledExactlyOnceWith({ how: "join", link: LINK, name: null });
  });

  it("leaves a dialog the user opened as it was", async () => {
    const props = openPair(null);
    await settle();
    expect(document.activeElement?.tagName).not.toBe("H2");
    linkField().value = "https://batonly.ai/pair#mine";
    linkField().dispatchEvent(new Event("input", { bubbles: true }));
    flushSync();
    props.incoming = { link: LINK, seq: 2 };
    flushSync();
    await settle();
    expect(linkField().value).toBe("https://batonly.ai/pair#mine");
    expect(buttonIn(document.body, "Use it")).not.toBeNull();
  });
});
