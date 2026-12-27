// The approvals window's lines that depend on the connector (#1326 r5): derived, never stored. One exception, which
// can't go stale: `info.problem` (why the list can't be read) is shown as it is, straight from the state now; while it
// is there, `windowLines` shows no notice and no Resume.
//
// The window stores only facts: what the person pressed, what the answer was, and the connector state it was about
// (`at`, the window's state counter when it happened). `windowLines` derives every connector-dependent line from the
// connector's state now, those facts, the rows and the controls on screen. A line about a state shows only while that
// state still holds (`at === conn.epoch`); nothing is cleared by hand. Tested in approvalsWindow.test.ts.

import { NOT_RUNNING_LINE, QUEUED_RUNNING_AGAIN, RESUME_WORDS, START_SHARING } from "./approval";

/**
 * The connector as the window sees it now. `running` null: not known (no state read yet). `epoch` goes up each time
 * `running` or `problem` changes, so a fact recorded at another epoch is about a state that no longer holds.
 */
export interface ConnNow {
  running: boolean | null;
  problem: boolean;
  epoch: number;
}

/** The key whose change starts a new epoch. */
export function connKey(info: { running: boolean; problem: string | null } | null): string {
  return info === null ? "none" : `${info.running ? "running" : "stopped"}|${info.problem === null ? "" : "problem"}`;
}

/** A refused decision on a row: the connector's code, the words it got, and the epoch of the answer. */
export interface RowRefusal {
  code: string;
  text: string;
  at: number;
}

/** "Resume sharing": pressed at `at` (press number `id`); `answer` once it came. */
export interface ResumeFact {
  id: number;
  at: number;
  answer: null | "done" | "declined" | "failed";
}

export interface WindowFacts {
  /** A decision was refused because sharing is paused, and no resume has succeeded since. */
  paused: boolean;
  resume: ResumeFact | null;
  /** The app's "can't open now" line for this window's "Turn sharing on" (App's `note`), and when it came. */
  turnOnNote: { text: string; at: number } | null;
  /** Per row key. */
  refusals: Record<string, RowRefusal>;
}

/** A row of the window, waiting or gone (rows never leave an open window); only a waiting row shows its line. */
export interface WindowRow {
  key: string;
}

export interface WindowLines {
  /** The "can't open now" line, while the state it was about holds and the button it names is on screen. */
  note: string | null;
  /** The Resume sharing button (its label), or null when it is not on screen. */
  resume: string | null;
  /** The line after a resume answer, while the state it describes holds. */
  resumeLine: string | null;
  /** The not-running notice: its line, and either the Turn sharing on button or the way on in words. */
  notice: null | { line: string; turnOn: boolean; words: string | null };
  /** Each row's refusal line (live rows only show it), by key; absent when none. */
  rowLines: Record<string, string>;
}

/** The queued codes: a decision the connector has queued, which a restart can still drop (see `QUEUED_STOPPED`). */
const QUEUED = ["queued_not_running", "queued_starting", "queued_waiting", "queued_running"];

/**
 * A queued decision once the connector is seen not running. They promise no result: a restart can drop it (a queued
 * approval lapses after five minutes in the queue, a revoke supersedes it, a request past its deadline or withdrawn is
 * no longer waiting). The row stays in the window, waiting or marked gone, so "check this request" can be followed.
 */
export const QUEUED_STOPPED = "The connector stopped before your decision took effect. When it runs again, check this request: you may need to decide again.";
/** As `QUEUED_STOPPED`, for a decision the connector had started acting on (`queued_running`). */
export const QUEUED_STOPPED_ACTING = "The connector stopped while it was acting on your decision. When it runs again, check this request to see whether it took effect.";

/**
 * One row's refusal line now. "Not running" only while that state holds and the connector is not seen running; a
 * queued decision by what the connector is doing now (stopped, or running again since the answer: check the request,
 * nothing promised); every other refusal says what happened, which stays true.
 */
export function rowLine(conn: ConnNow, r: RowRefusal): string | null {
  if (r.code === "connector_not_running") return r.at === conn.epoch && conn.running !== true ? r.text : null;
  if (QUEUED.includes(r.code)) {
    if (conn.running === false) return r.code === "queued_not_running" ? r.text : r.code === "queued_running" ? QUEUED_STOPPED_ACTING : QUEUED_STOPPED;
    if (conn.running === true && (r.code === "queued_not_running" || r.at !== conn.epoch)) return QUEUED_RUNNING_AGAIN;
    // Not known now, and the answer was about another state: nothing it said can be said.
    if (conn.running === null && r.at !== conn.epoch) return null;
    return r.text;
  }
  return r.text;
}

/**
 * Every connector-dependent line of the window. `controls.turnOn`: the app's "Turn sharing on" exists here
 * (`canShareFromHere`); without it the notice says the way on in words that name no control.
 */
export function windowLines(conn: ConnNow, facts: WindowFacts, rows: WindowRow[], controls: { turnOn: boolean }): WindowLines {
  const runs = conn.running === true && !conn.problem;
  const stopped = conn.running === false && !conn.problem;
  const notice = stopped && rows.length > 0 ? { line: NOT_RUNNING_LINE, turnOn: controls.turnOn, words: controls.turnOn ? null : START_SHARING } : null;
  const resumeAnswer = facts.resume?.answer ?? null;
  const rowLines: Record<string, string> = {};
  for (const r of rows) {
    const f = facts.refusals[r.key];
    const line = f ? rowLine(conn, f) : null;
    if (line !== null) rowLines[r.key] = line;
  }
  return {
    note: facts.turnOnNote !== null && facts.turnOnNote.at === conn.epoch && notice?.turnOn === true ? facts.turnOnNote.text : null,
    resume: facts.paused && runs ? (facts.resume !== null && resumeAnswer === null ? RESUME_WORDS.working : RESUME_WORDS.button) : null,
    // A declined or failed answer goes with the button it leaves (a later accepted decision ends the pause).
    resumeLine:
      resumeAnswer !== null && facts.resume!.at === conn.epoch && runs && (resumeAnswer === "done" || facts.paused) ? RESUME_WORDS[resumeAnswer] : null,
    notice,
    rowLines,
  };
}

/** The facts after a refused decision on row `key` (`text`: its words, from `refusalWords`). */
export function refused(facts: WindowFacts, key: string, r: RowRefusal): WindowFacts {
  return {
    ...facts,
    paused: facts.paused || r.code === "sharing_paused",
    // A new pause: an earlier resume's answer is about another state.
    resume: r.code === "sharing_paused" ? null : facts.resume,
    refusals: { ...facts.refusals, [key]: r },
  };
}

/** The facts once the person presses a row's decision again: its earlier refusal is answered by the new press. */
export function pressed(facts: WindowFacts, key: string): WindowFacts {
  if (!(key in facts.refusals)) return facts;
  const refusals = { ...facts.refusals };
  delete refusals[key];
  return { ...facts, refusals };
}

/** The facts after "Resume sharing" is pressed (`at`: the epoch then; `id`: this press), and after its answer. */
export function resumePressed(facts: WindowFacts, at: number, id: number = 1): WindowFacts {
  return { ...facts, resume: { id, at, answer: null } };
}
/** An answer counts only for the press it answers: one that comes after a new pause or press changes nothing. */
export function resumeAnswered(facts: WindowFacts, answer: "done" | "declined" | "failed", id: number = 1): WindowFacts {
  if (facts.resume === null || facts.resume.id !== id) return facts;
  return { ...facts, paused: answer === "done" ? false : facts.paused, resume: { ...facts.resume, answer } };
}

/** A decision the connector accepted: sharing is not paused (whatever resumed it, here or elsewhere). */
export function accepted(facts: WindowFacts): WindowFacts {
  return facts.paused ? { ...facts, paused: false } : facts;
}

export const NO_FACTS: WindowFacts = { paused: false, resume: null, turnOnNote: null, refusals: {} };
