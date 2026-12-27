import { describe, expect, it } from "vitest";
import { NOT_RUNNING_LINE, QUEUED_RUNNING_AGAIN, RESUME_WORDS, START_SHARING, refusalWords } from "./approval";
import {
  NO_FACTS,
  QUEUED_STOPPED,
  QUEUED_STOPPED_ACTING,
  accepted,
  connKey,
  pressed,
  refused,
  resumeAnswered,
  resumePressed,
  windowLines,
  type ConnNow,
  type ResumeFact,
  type WindowFacts,
  type WindowLines,
  type WindowRow,
} from "./approvalsWindow";
import { TURN_ON_NOT_NOW } from "./shareFlow";

// #1326 r5: the approvals window's connector-dependent lines, derived from (state now, facts, rows, controls).

const CODES = [
  "connector_not_running",
  "queued_not_running",
  "queued_starting",
  "queued_waiting",
  "queued_running",
  "sharing_paused",
  "queue_full",
] as const;
const text = (code: string) => refusalWords({ code, params: {} }).text;
const STATE_WORDS = {
  notRunning: text("connector_not_running"),
  queuedStopped: text("queued_not_running"),
  starting: text("queued_starting"),
  waiting: text("queued_waiting"),
  acting: text("queued_running"),
};

/** Every string the window shows from these lines, in order. */
function shown(l: WindowLines): string[] {
  const out: string[] = [];
  if (l.note) out.push(l.note);
  if (l.resume) out.push(l.resume);
  if (l.resumeLine) out.push(l.resumeLine);
  if (l.notice) {
    out.push(l.notice.line);
    if (l.notice.words) out.push(l.notice.words);
    if (l.notice.turnOn) out.push("[Turn sharing on]");
  }
  out.push(...Object.values(l.rowLines));
  return out;
}

/**
 * The rules every combination keeps. Returns each broken rule (empty: all kept), so the 11,000 combinations cost one
 * expect, not one per rule and combination (each `expect` costs far more than the check, and the time limit is shared).
 */
function broken(conn: ConnNow, facts: WindowFacts, rows: WindowRow[], turnOn: boolean, l: WindowLines): string[] {
  const out: string[] = [];
  const rule = (kept: boolean, what: string) => {
    if (!kept) out.push(what);
  };
  const runs = conn.running === true && !conn.problem;
  const stopped = conn.running === false && !conn.problem;
  const all = shown(l);
  const rowTexts = Object.values(l.rowLines);
  const PROMISE = /will act|will finish|acts on it|finishes|on its own|shortly/;
  // 1. No line contradicts the state now.
  if (!runs) {
    // Resume can't reach a connector that is not running, or whose state can't be read.
    rule(l.resume === null, "resume shown while not running");
    rule(l.resumeLine === null, "resume line shown while not running");
  }
  if (conn.running !== true) rule(!rowTexts.includes(QUEUED_RUNNING_AGAIN), "running again while not running");
  if (conn.running === true) {
    rule(l.notice === null, "notice while running");
    rule(!rowTexts.includes(STATE_WORDS.notRunning), "not running while running");
    rule(!rowTexts.includes(STATE_WORDS.queuedStopped), "queued stopped while running");
    rule(!rowTexts.includes(QUEUED_STOPPED), "QUEUED_STOPPED while running");
  }
  if (conn.running === false) {
    for (const t of [STATE_WORDS.starting, STATE_WORDS.waiting, STATE_WORDS.acting, QUEUED_RUNNING_AGAIN]) rule(!rowTexts.includes(t), `"${t}" while stopped`);
    // r6: nothing promises a result a restart can drop (a lapsed approval, a superseded command, a passed deadline).
    for (const t of rowTexts) rule(!PROMISE.test(t), `promise while stopped: ${t}`);
  }
  // Nor in any other state: a queued decision is "check this request", since the queue can drop it (r6).
  for (const t of rowTexts) rule(!PROMISE.test(t), `promise: ${t}`);
  rule((l.notice !== null) === (stopped && rows.length > 0), "notice exactly when stopped with rows");
  // An answer or a press is shown only while the state it was about holds.
  if (l.resumeLine !== null) rule(facts.resume?.at === conn.epoch, "resume line from another state");
  if (l.note !== null) rule(facts.turnOnNote?.at === conn.epoch, "note from another state");
  for (const [k, t] of Object.entries(l.rowLines)) {
    if (t === STATE_WORDS.notRunning) rule(facts.refusals[k]?.at === conn.epoch, `not running line from another state on ${k}`);
  }
  // Only rows on screen have lines.
  for (const k of Object.keys(l.rowLines)) rule(rows.some((r) => r.key === k), `line on a row not on screen: ${k}`);
  // The window can't see whether sharing is paused (ApprovalsState doesn't carry it; it may be resumed elsewhere): no
  // line says it is or stays paused now (#1326 r6). A row may say it was paused, in the past tense.
  for (const s of all) rule(!/is paused|stays paused|still paused|remains paused/i.test(s), `says paused now: ${s}`);
  // 2. No instruction twice: the way on, the resume button, the "can't open now" line.
  for (const t of [START_SHARING, RESUME_WORDS.button, RESUME_WORDS.working, TURN_ON_NOT_NOW, "[Turn sharing on]", NOT_RUNNING_LINE]) {
    rule(all.filter((s) => s === t).length <= 1, `twice: ${t}`);
  }
  rule(!(l.notice !== null && l.notice.turnOn && l.notice.words !== null), "both the button and the words");
  // 3. No control named that is not on screen.
  for (const s of all) {
    rule(!s.includes("Share an agent"), `names Share an agent: ${s}`);
    if (s !== "[Turn sharing on]" && s.includes("Turn sharing on")) rule(l.notice?.turnOn === true, `names Turn sharing on, not shown: ${s}`);
    if (s !== RESUME_WORDS.button && s !== RESUME_WORDS.working && s.includes("Resume sharing")) rule(l.resume !== null, `names Resume sharing, not shown: ${s}`);
  }
  if (l.notice?.turnOn) rule(turnOn, "Turn sharing on button with no control");
  return out;
}

describe("windowLines over every combination", () => {
  it("keeps the rules: nothing contradicts the state, no instruction twice, no control named that is not shown", () => {
    let n = 0;
    const failures: string[] = [];
    const conns: Omit<ConnNow, "epoch">[] = [];
    for (const running of [true, false, null]) for (const problem of [false, true]) conns.push({ running, problem });
    const resumes: (ResumeFact | null)[] = [null];
    for (const answer of [null, "done", "declined", "failed"] as const) {
      resumes.push({ id: 1, at: 5, answer });
      resumes.push({ id: 1, at: 4, answer });
    }
    const notes = [null, { text: TURN_ON_NOT_NOW, at: 5 }, { text: TURN_ON_NOT_NOW, at: 4 }];
    // The rows (waiting or gone are the same to windowLines; the window shows a line only on a waiting row): none; one
    // approved (no refusal); one per code, at the epoch now or before; two at once.
    const rowSets: { rows: WindowRow[]; refusals: WindowFacts["refusals"] }[] = [
      { rows: [], refusals: {} },
      { rows: [{ key: "ok" }], refusals: {} },
    ];
    for (const code of CODES)
      for (const at of [5, 4])
        rowSets.push({ rows: [{ key: "r" }], refusals: { r: { code, text: text(code), at } } });
    rowSets.push({
      rows: [
        { key: "a" },
        { key: "b" },
      ],
      refusals: { a: { code: "connector_not_running", text: text("connector_not_running"), at: 5 }, b: { code: "queued_not_running", text: text("queued_not_running"), at: 5 } },
    });
    for (const c of conns)
      for (const paused of [false, true])
        for (const resume of resumes)
          for (const turnOnNote of notes)
            for (const set of rowSets)
              for (const turnOn of [true, false]) {
                const conn: ConnNow = { ...c, epoch: 5 };
                const facts: WindowFacts = { paused, resume, turnOnNote, refusals: set.refusals };
                const l = windowLines(conn, facts, set.rows, { turnOn });
                const bad = broken(conn, facts, set.rows, turnOn, l);
                // The first few in full; the count says how many more.
                if (bad.length > 0 && failures.length < 20) failures.push(`${bad.join("; ")} in ${JSON.stringify({ conn, facts, rows: set.rows, turnOn })}`);
                else if (bad.length > 0) failures.push("…");
                n++;
              }
    expect(failures).toEqual([]);
    expect(n).toBeGreaterThan(10_000);
  });

  it("says the expected words in the plain cases", () => {
    const conn = (running: boolean | null, epoch = 1): ConnNow => ({ running, problem: false, epoch });
    const row = [{ key: "r" }];
    const f = (code: string, at: number) => refused(NO_FACTS, "r", { code, text: text(code), at });
    expect(windowLines(conn(false), f("connector_not_running", 1), row, { turnOn: true }).rowLines.r).toBe(STATE_WORDS.notRunning);
    expect(windowLines(conn(true, 2), f("connector_not_running", 1), row, { turnOn: true }).rowLines.r).toBeUndefined();
    expect(windowLines(conn(true, 2), f("queued_not_running", 1), row, { turnOn: true }).rowLines.r).toBe(QUEUED_RUNNING_AGAIN);
    expect(windowLines(conn(false, 3), f("queued_not_running", 1), row, { turnOn: true }).rowLines.r).toBe(STATE_WORDS.queuedStopped);
    expect(windowLines(conn(true), f("queued_waiting", 1), row, { turnOn: true }).rowLines.r).toBe(STATE_WORDS.waiting);
    expect(windowLines(conn(false, 2), f("queued_waiting", 1), row, { turnOn: true }).rowLines.r).toBe(QUEUED_STOPPED);
    expect(windowLines(conn(true, 3), f("queued_running", 1), row, { turnOn: true }).rowLines.r).toBe(QUEUED_RUNNING_AGAIN);
    expect(windowLines(conn(false, 2), f("queued_running", 1), row, { turnOn: true }).rowLines.r).toBe(QUEUED_STOPPED_ACTING);
    expect(windowLines(conn(false, 2), f("queued_starting", 1), row, { turnOn: true }).rowLines.r).toBe(QUEUED_STOPPED);
    // A decision the connector accepts shows sharing is not paused, whatever resumed it (here, Settings, the tray).
    expect(accepted(f("sharing_paused", 1)).paused).toBe(false);
    expect(windowLines(conn(true), accepted(f("sharing_paused", 1)), row, { turnOn: true }).resume).toBeNull();
    expect(windowLines(conn(false), NO_FACTS, row, { turnOn: false }).notice).toEqual({ line: NOT_RUNNING_LINE, turnOn: false, words: START_SHARING });
    expect(windowLines(conn(false), NO_FACTS, row, { turnOn: true }).notice).toEqual({ line: NOT_RUNNING_LINE, turnOn: true, words: null });
    // r5 nit 1: a gone row (the paused request, canceled) still gets the way on.
    expect(windowLines(conn(false), f("sharing_paused", 1), [{ key: "r" }], { turnOn: true }).notice).not.toBeNull();
    // Resume: pressed, answered while the state held, then the connector stopped.
    let facts = resumePressed(f("sharing_paused", 1), 1);
    expect(windowLines(conn(true), facts, row, { turnOn: true }).resume).toBe(RESUME_WORDS.working);
    facts = resumeAnswered(facts, "done");
    expect(windowLines(conn(true), facts, row, { turnOn: true })).toMatchObject({ resume: null, resumeLine: RESUME_WORDS.done });
    expect(windowLines(conn(false, 2), facts, row, { turnOn: true }).resumeLine).toBeNull();
    // r5 item 3: an answer that comes after the connector stopped is about another state: not said.
    const late = resumeAnswered(resumePressed(f("sharing_paused", 1), 1), "done");
    expect(windowLines(conn(false, 2), late, row, { turnOn: true }).resumeLine).toBeNull();
    expect(windowLines(conn(true, 3), late, row, { turnOn: true }).resumeLine).toBeNull();
    // A declined resume keeps the button, while it runs.
    expect(RESUME_WORDS.declined).toBe("You chose not to resume sharing from here.");
    expect(RESUME_WORDS.failed).toContain("from this window");
    const no = resumeAnswered(resumePressed(f("sharing_paused", 1), 1), "declined");
    expect(windowLines(conn(true), no, row, { turnOn: true })).toMatchObject({ resume: RESUME_WORDS.button, resumeLine: RESUME_WORDS.declined });
    expect(windowLines(conn(false, 2), no, row, { turnOn: true }).resume).toBeNull();
    expect(windowLines(conn(true, 3), no, row, { turnOn: true })).toMatchObject({ resume: RESUME_WORDS.button, resumeLine: null });
    // r5 should-fix: the "can't open now" line goes once it runs, and does not come back.
    const noted: WindowFacts = { ...NO_FACTS, turnOnNote: { text: TURN_ON_NOT_NOW, at: 1 } };
    expect(windowLines(conn(false), noted, row, { turnOn: true }).note).toBe(TURN_ON_NOT_NOW);
    expect(windowLines(conn(true, 2), noted, row, { turnOn: true }).note).toBeNull();
    expect(windowLines(conn(false, 3), noted, row, { turnOn: true }).note).toBeNull();
    // An answer counts only for the press it answers.
    const twice = resumePressed(f("sharing_paused", 1), 1, 2);
    expect(resumeAnswered(twice, "done", 1)).toBe(twice);
    expect(resumeAnswered(twice, "done", 2).paused).toBe(false);
    // A new press answers the old refusal.
    expect(windowLines(conn(false), pressed(f("connector_not_running", 1), "r"), row, { turnOn: true }).rowLines.r).toBeUndefined();
  });
});

describe("windowLines after a change of state", () => {
  // For every pair of states: the lines after the change are those of a fresh window in the new state with the same
  // facts. Only whether a fact is about the state now matters, never how the window got there.
  const states: Omit<ConnNow, "epoch">[] = [
    { running: true, problem: false },
    { running: false, problem: false },
    { running: false, problem: true },
    { running: null, problem: false },
  ];
  const key = (c: Omit<ConnNow, "epoch">) => connKey(c.running === null ? null : { running: c.running, problem: c.problem ? "x" : null });
  // The facts a window can hold, each recorded at `at`.
  const factsAt = (at: number): WindowFacts[] => {
    const base = refused(NO_FACTS, "r", { code: "sharing_paused", text: text("sharing_paused"), at });
    return [
      NO_FACTS,
      base,
      resumePressed(base, at),
      resumeAnswered(resumePressed(base, at), "done"),
      resumeAnswered(resumePressed(base, at), "declined"),
      ...CODES.map((code) => refused(NO_FACTS, "q", { code, text: text(code), at })),
      { ...NO_FACTS, turnOnNote: { text: TURN_ON_NOT_NOW, at } },
    ];
  };
  const rows = [
    { key: "r" },
    { key: "q" },
  ];
  it.each(states.flatMap((a) => states.map((b) => [a, b] as const)))("from %j to %j", (a, b) => {
    const changed = key(a) !== key(b);
    const before = factsAt(7);
    for (let i = 0; i < before.length; i++) {
      for (const turnOn of [true, false]) {
        // The window: the facts came at epoch 7 in state a, then the state became b.
        const after = windowLines({ ...b, epoch: changed ? 8 : 7 }, before[i]!, rows, { turnOn });
        // A fresh window opened in state b, holding the same facts, from before (changed) or from now.
        const fresh = windowLines({ ...b, epoch: 1 }, factsAt(changed ? 0 : 1)[i]!, rows, { turnOn });
        expect(after, `${i} ${turnOn}`).toEqual(fresh);
      }
    }
  });
});
