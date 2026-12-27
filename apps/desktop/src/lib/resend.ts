// "Edit and send again": what an ended task fills in in the Send dialog, the
// limits a follow-up starts from, and unsent drafts. Pure helpers, tested in
// resend.test.ts. The back end still checks every send (batonly-client's
// validate.rs); nothing here replaces that.

import { paysForAi } from "./billing";
import { duration, effectiveCaps, isUsd, quotedDevice, usd } from "./format";
import { DRAFT_PREFIX, kept } from "./kept";
import { plainChatOf } from "./plainChat";
import { offeredModes } from "./starter";
import type { AgentSummary, Caps, PeerView, TaskView, Usage } from "./types";

/** The limit fields of the Send dialog and of a follow-up. */
export interface LimitFields {
  /** A decimal amount in dollars, as typed. Only used when A pays for the model. */
  spend: string;
  /** The time cap as the minutes field shows it; empty (null) means no time cap of A's own. */
  minutes: number | null;
  /**
   * The exact time cap in seconds that `minutes` stands for while A hasn't
   * changed the field (an earlier task's cap, or the grant's maximum, need
   * not be whole minutes). Null: `minutes` is what A typed.
   */
  seconds: number | null;
  turns: number | null;
}

export type CapName = "spend" | "time" | "turns";

/**
 * Whether a spend cap applies in this mode: every mode A pays for ("You
 * pay", Mode 2, and Mode 3), where A's key is minted with it. The back end
 * refuses such a send without A's own spend cap (`spend_cap_missing`).
 */
export function youPay(mode: number): boolean {
  return paysForAi(mode);
}

/**
 * A name from the other device, isolated (U+2068 … U+2069) so that
 * direction-changing characters in it can't reorder the sentence around it.
 */
export function isolate(name: string): string {
  return `\u2068${name}\u2069`;
}

/** The reasons against sending to the task's own agent that the Send dialog gets A past. */
const EDIT_HINTS: readonly string[] = [
  // The agent can't be sent to: A can pick another.
  "peer_unpaired",
  "peer_unverified",
  "peer_key_unusable",
  "grant_revoked",
  "grant_expired",
  "agent_not_shared",
  // Mode 3 between devices not both marked as the user's own (A's
  // `mode3_needs_own_device`, also after B's `mode3_not_own_device`): never
  // a plain resend, but the Send dialog doesn't keep a mode the agent no
  // longer offers, so A can send in another mode or to another agent.
  "mode3_needs_own_device",
  // Files need the connection: A can send without them, or once it is back.
  "offline_with_files",
];

/**
 * Whether an ended task offers "Edit and send again": the backend allows it
 * (`actions.send_again`), or refuses it only for one of the known reasons
 * the Send dialog gets A past (`EDIT_HINTS`). For those, `why_not` is a hint
 * (`editHint` in actions.ts), not a reason to hide the button. They come
 * first in the backend's table whatever the task is, so the task must then
 * also be one that ended without a result (failed, a cap stop included,
 * interrupted, never delivered, declined or canceled) with no newer attempt.
 * Anything else, a code this build doesn't know or no code at all included,
 * doesn't offer it. (The Rust side checks the same before it lets the
 * task's files be attached again.)
 */
export function canEditAndResend(t: Pick<TaskView, "actions" | "status" | "resubmitted">): boolean {
  const a = t.actions.send_again;
  if (a.allowed) return true;
  if (a.why_not === null || !EDIT_HINTS.includes(a.why_not)) return false;
  return (
    [
      "failed",
      "stopped_at_limit",
      "interrupted",
      "not_delivered",
      "declined_by_b",
      "not_accepted",
      "canceled",
    ].includes(t.status) && !t.resubmitted
  );
}

/**
 * The cap the other computer says ended the task, if any: the task's reason,
 * else its final usage record. The model key running out (`key_limit`) is
 * the spend cap: the key is minted with it.
 */
export function capHit(t: Pick<TaskView, "reason" | "usage">): CapName | null {
  const named = (code: string | null | undefined): CapName | null =>
    code === "cap_spend" || code === "key_limit"
      ? "spend"
      : code === "cap_wall_clock"
        ? "time"
        : code === "cap_turns"
          ? "turns"
          : null;
  return named(t.reason) ?? named(t.usage?.cap_hit);
}

/** What a new task after an ended one goes by, over all of that task's attempts. */
export interface ResendBasis {
  /** The first attempt's limits: a resubmitted attempt's own are only what the earlier attempts left. */
  caps: Caps;
  b_caps?: Caps | null;
  /** How many attempts there were up to the task. */
  attempts: number;
  /**
   * The usage record of the attempt that ended (the task itself), and that
   * attempt's own effective caps to hold it against. Only that attempt's:
   * whether a resubmitted attempt's record counts the earlier attempts too
   * isn't certain, and an earlier attempt's record says nothing about why
   * this one ended.
   */
  usage: Usage | null;
  attemptCaps: Caps;
  /** A's own clock: seconds from sending the attempt that ended to the last change of it. Null if not known. */
  elapsedS: number | null;
}

/** Seconds from `from` to `to` (ISO times), by A's own clock; null if either can't be read or they run backwards. */
function secondsBetween(from: string, to: string): number | null {
  const s = (Date.parse(to) - Date.parse(from)) / 1000;
  return Number.isFinite(s) && s >= 0 ? s : null;
}

/**
 * The basis for a new task after `t`: the first attempt's limits (found
 * through `resubmit_of`, as far as `tasks` knows the chain), and the ended
 * attempt's own usage record, caps and time.
 */
export function resendBasis(t: TaskView, tasks: TaskView[]): ResendBasis {
  let first = t;
  let attempts = 1;
  const seen = new Set([t.local_id]);
  while (first.resubmit_of) {
    const earlier = tasks.find((x) => x.local_id === first.resubmit_of);
    if (!earlier || seen.has(earlier.local_id)) break;
    seen.add(earlier.local_id);
    first = earlier;
    attempts += 1;
  }
  return {
    caps: first.caps,
    b_caps: first.b_caps,
    attempts,
    usage: t.usage,
    attemptCaps: effectiveCaps(t),
    elapsedS: secondsBetween(t.created_at, t.updated_at),
  };
}

// ---------- exact money ----------

const PICO = 10n ** 12n;

/** A USD decimal in picodollars (money is never a float); null if it isn't an amount. */
function pico(amount: string | null | undefined): bigint | null {
  if (!amount || !isUsd(amount)) return null;
  const [whole, frac = ""] = amount.trim().split(".");
  return BigInt(whole || "0") * PICO + BigInt((frac + "000000000000").slice(0, 12));
}

/** Picodollars as a decimal with at least two places: "1.00", "0.006877". */
function fromPico(p: bigint): string {
  const frac = (p % PICO).toString().padStart(12, "0").replace(/0+$/, "");
  return `${p / PICO}.${frac.padEnd(2, "0")}`;
}

/** Twice a USD amount, exactly; null if it isn't an amount or the result is too large to be one. */
export function usdDouble(amount: string): string | null {
  const p = pico(amount);
  if (p === null) return null;
  const twice = fromPico(p * 2n);
  return isUsd(twice) ? twice : null;
}

/** The smaller of two USD amounts, exactly; the one that is an amount if the other isn't. */
export function usdMin(a: string, b: string | null | undefined): string {
  const pa = pico(a);
  const pb = pico(b);
  if (pb === null || b == null) return a;
  if (pa === null) return b;
  return pb < pa ? b : a;
}

// ---------- limits ----------

/** Seconds as the minutes field shows them: 1800 → 30, 90 → 1.5, 7201 → 120.02. */
export function shownMinutes(seconds: number): number {
  return Math.round((seconds / 60) * 100) / 100;
}

/**
 * The time cap the fields ask for, in seconds: the exact seconds the minutes
 * field stands for while A hasn't changed it, else what A typed. Null: none.
 */
export function fieldSeconds(f: Pick<LimitFields, "minutes" | "seconds">): number | null {
  if (f.minutes == null || !(f.minutes > 0)) return null;
  if (f.seconds != null && f.minutes === shownMinutes(f.seconds)) return f.seconds;
  return Math.max(1, Math.round(f.minutes * 60));
}

/** The fields for a time cap of exactly `seconds` (none for null). */
function timeFields(seconds: number | null | undefined): Pick<LimitFields, "minutes" | "seconds"> {
  return seconds ? { minutes: shownMinutes(seconds), seconds } : { minutes: null, seconds: null };
}

/**
 * `fields` with each limit lowered to the most the other person allows
 * (`max`), where it is above. A maximum that can't be read lowers nothing
 * (the back end refuses what is over).
 */
export function clampLimits(fields: LimitFields, max: Caps | null | undefined): LimitFields {
  if (!max) return fields;
  const out = { ...fields };
  if (isUsd(fields.spend)) out.spend = usdMin(fields.spend.trim(), max.spend_usd);
  const s = fieldSeconds(fields);
  if (s != null && max.wall_clock_s && s > max.wall_clock_s) Object.assign(out, timeFields(max.wall_clock_s));
  if (fields.turns != null && max.turns && fields.turns > max.turns) out.turns = max.turns;
  return out;
}

/** Whether two sets of limit fields ask for the same. */
export function sameLimits(a: LimitFields, b: LimitFields): boolean {
  return a.spend === b.spend && a.minutes === b.minutes && a.seconds === b.seconds && a.turns === b.turns;
}

/** The caps a send asks for, from the limit fields: an empty field asks for none of its own. */
export function limitsToCaps(mode: number, fields: LimitFields): Caps {
  const caps: Caps = {};
  if (youPay(mode)) caps.spend_usd = fields.spend.trim();
  const s = fieldSeconds(fields);
  if (s != null) caps.wall_clock_s = s;
  if (fields.turns != null && fields.turns > 0) caps.turns = fields.turns;
  return caps;
}

/**
 * What is wrong with the limit fields, in words, or null. (The Send dialog's
 * form checks its inputs itself; a follow-up's limits sit in a closed
 * disclosure, where the browser can't point at a field.)
 */
export function limitsProblem(mode: number, fields: LimitFields): string | null {
  if (youPay(mode) && !isUsd(fields.spend)) return "Enter the spend cap as an amount in dollars, like 0.50.";
  if (fields.minutes != null && !(fields.minutes > 0)) {
    return "Enter the time cap as a number of minutes above 0, or leave it empty.";
  }
  if (fields.turns != null && !(Number.isInteger(fields.turns) && fields.turns > 0)) {
    return "Enter the turn cap as a whole number above 0, or leave it empty.";
  }
  return null;
}

/** A higher cap A can take with one click. Never applied by itself. */
export interface CapSuggestion {
  /** The button: "Use $1.00". */
  label: string;
  /** The fields it sets. */
  limits: Partial<LimitFields>;
}

/** What to start the limit fields from, after an ended task. */
export interface LimitPlan {
  /** The task's own limits, lowered to what the grant allows today. Never raised. */
  limits: LimitFields;
  /** The cap the other computer says ended the task: its field is highlighted. */
  hit: CapName | null;
  /** What happened to that cap, in words. */
  note: string | null;
  /** A higher cap to offer, when raising it can help. */
  suggestion: CapSuggestion | null;
}

const CAP_WORDS: Record<CapName, string> = { spend: "spend cap", time: "time cap", turns: "turn cap" };

function turnsText(n: number): string {
  return `${n} turn${n === 1 ? "" : "s"}`;
}

/** At least four fifths of `cap`: close enough to it to have been stopped by it. */
const near = (used: bigint, cap: bigint) => used * 5n >= cap * 4n;

/**
 * Why a cap stop isn't taken at the other computer's word, in words, or
 * null when the records bear it out. The reason and the usage record are
 * both the other computer's, so the offer of a higher cap needs more.
 * `usage` and `held` are the ended attempt's own record and caps.
 *
 * - No usage record from the attempt that ended: nothing bears it out.
 * - spend: a reported cost near the cap.
 * - time: the shorter of what the record says and what A's own clock
 *   allows (the attempt can't have run longer than from when A sent it to
 *   when A last heard of it), near the cap. A's clock is a loose bound: it
 *   includes waiting for the other computer.
 * - turns: the record near the cap. A has no count of its own.
 */
function capStopDoubt(usage: Usage | null, elapsedS: number | null | undefined, hit: CapName, held: Caps): string | null {
  if (!usage) return "it sent no usage record for it";
  if (hit === "spend") {
    const cap = pico(held.spend_usd);
    if (cap === null) return null;
    const cost = pico(usage.cost_usd);
    if (cost === null) return "it didn't report what was spent";
    return near(cost, cap) ? null : `it reported only ${usd(usage.cost_usd)} of ${usd(held.spend_usd)} used`;
  }
  if (hit === "time") {
    const cap = held.wall_clock_s;
    if (!cap) return null;
    const said = Math.round(usage.wall_clock_s);
    if (!near(BigInt(said), BigInt(cap))) return `it reported only ${duration(said)} of ${duration(cap)} used`;
    const own = elapsedS == null ? null : Math.round(elapsedS);
    if (own !== null && !near(BigInt(own), BigInt(cap))) {
      return `the task ended ${duration(own)} after you sent it, well short of ${duration(cap)}`;
    }
    return null;
  }
  if (!held.turns || near(BigInt(Math.round(usage.turns)), BigInt(held.turns))) return null;
  return `it reported only ${turnsText(usage.turns)} of ${held.turns} used`;
}

/**
 * The limits to start from when sending an ended task again or following it
 * up: the task's own, exactly, and nothing above what `max` (the agent's
 * maximum, from the grant) allows today. A cap that ended the task is never
 * raised here: the plan names it and, where raising can help, offers twice
 * the cap (within `max`) as a suggestion for A to take.
 *
 * `max` null: the agent's limits aren't known, so nothing is suggested.
 * From `resendBasis`: `attempts`, how many attempts the caps were spread
 * over; `attemptCaps`, the ended attempt's own caps, which its usage record
 * (`task.usage`) is held against; `elapsedS`, how long it took by A's clock.
 * `ownSpendUsd`: what A's own key was charged for the task. A higher spend
 * cap is offered only on that figure; the cost the other computer reports
 * can rule the offer out but never earns it. (Nothing supplies it yet: the
 * task view doesn't carry A's reconciled spend.)
 *
 * A's own spending limit per task (`key_limits().spend_usd`) isn't applied
 * here: the Send dialog says when a spend is above it, with the limit to
 * take in one click and a link to the setting.
 */
export function suggestLimits(
  task: Pick<TaskView, "caps" | "b_caps" | "reason" | "usage" | "peer_name">,
  max: Caps | null | undefined,
  options: {
    fallback?: Partial<LimitFields>;
    attempts?: number;
    attemptCaps?: Caps;
    elapsedS?: number | null;
    ownSpendUsd?: string | null;
  } = {},
): LimitPlan {
  const fallback: LimitFields = { spend: "0.50", minutes: null, seconds: null, turns: null, ...options.fallback };
  const attempts = options.attempts ?? 1;
  const own = task.caps;
  const held = effectiveCaps(task);
  // The other device's word: always Device “…”, and isolated.
  const who = isolate(quotedDevice(task.peer_name, "the other device"));
  const hit = capHit(task);
  const limits = clampLimits(
    {
      spend: own.spend_usd && isUsd(own.spend_usd) ? own.spend_usd : fallback.spend,
      ...(own.wall_clock_s ? timeFields(own.wall_clock_s) : { minutes: fallback.minutes, seconds: fallback.seconds }),
      turns: own.turns ?? fallback.turns,
    },
    max,
  );
  if (!hit) return { limits, hit, note: null, suggestion: null };
  const plan = (note: string, suggestion: CapSuggestion | null = null): LimitPlan => ({ limits, hit, note, suggestion });

  const cap = CAP_WORDS[hit];
  // The value the cap was hit at, in words.
  const atValue =
    hit === "spend"
      ? held.spend_usd && isUsd(held.spend_usd)
        ? usd(held.spend_usd)
        : null
      : hit === "time"
        ? held.wall_clock_s
          ? duration(held.wall_clock_s)
          : null
        : held.turns
          ? turnsText(held.turns)
          : null;
  if (atValue === null) return plan(`The ${cap} was hit. Raise it before sending again.`);
  const at = attempts > 1 ? `${atValue} over ${attempts} attempts` : atValue;

  // The other computer set it lower than A asked: raising A's own changes nothing.
  const loweredByThem =
    hit === "spend"
      ? held.spend_usd !== own.spend_usd
      : hit === "time"
        ? held.wall_clock_s !== own.wall_clock_s
        : held.turns !== own.turns;
  if (loweredByThem) {
    return plan(
      `The ${cap} was hit at ${at}, a limit ${who} set. Raising yours won't change it: ask the owner of ${who}, or make the request smaller.`,
    );
  }
  // The reason is the other computer's word. Unless the records bear it
  // out (for every attempt alike), don't suggest allowing more.
  const attemptCaps = options.attemptCaps ?? held;
  const doubt = capStopDoubt(task.usage, options.elapsedS, hit, attemptCaps);
  if (doubt) return plan(`${who} says the ${cap} was hit, but ${doubt}. Raising the cap may not help.`);
  // Money: the offer needs A's own figure for what the task cost, near the
  // cap. Without one, A can still raise the cap by hand.
  const ownSpend = pico(options.ownSpendUsd);
  const spendCap = pico(attemptCaps.spend_usd);
  const unproven = hit === "spend" && (ownSpend === null || spendCap === null || !near(ownSpend, spendCap));
  if (!max) return plan(`The ${cap} was hit at ${at}. Raise it before sending again.`);

  // Twice the cap, up to the most the grant allows.
  let value: string;
  let raised: boolean;
  let atMost: boolean;
  let patch: Partial<LimitFields>;
  if (hit === "spend") {
    const before = held.spend_usd as string;
    const twice = usdDouble(before) ?? before;
    const next = usdMin(twice, max.spend_usd);
    // A maximum that can't be read: nothing to suggest within.
    if (max.spend_usd != null && !isUsd(max.spend_usd)) return plan(`The ${cap} was hit at ${at}.`);
    raised = (pico(next) ?? 0n) > (pico(before) ?? 0n);
    atMost = (pico(next) ?? 0n) < (pico(twice) ?? 0n);
    value = usd(next);
    patch = { spend: next };
  } else if (hit === "time") {
    const before = held.wall_clock_s as number;
    const next = max.wall_clock_s ? Math.min(before * 2, max.wall_clock_s) : before * 2;
    raised = next > before;
    atMost = next < before * 2;
    value = duration(next);
    patch = timeFields(next);
  } else {
    const before = held.turns as number;
    const next = max.turns ? Math.min(before * 2, max.turns) : before * 2;
    raised = next > before;
    atMost = next < before * 2;
    value = turnsText(next);
    patch = { turns: next };
  }
  if (!raised) {
    return plan(
      `The ${cap} was hit at ${at}, the most ${who} allows. Ask the owner of ${who} for a higher limit, or make the request smaller.`,
    );
  }
  return plan(
    atMost ? `The ${cap} was hit at ${at}. ${value} is the most ${who} allows.` : `The ${cap} was hit at ${at}.`,
    unproven ? null : { label: `Use ${value}`, limits: patch },
  );
}

// ---------- the agent, skill and payment of the earlier task ----------

/** The agent the task went to, if it is still shared and can be sent to. */
export function resendAgent(task: Pick<TaskView, "agent_key">, agents: AgentSummary[]): AgentSummary | null {
  return agents.find((a) => a.key === task.agent_key && !a.unverified) ?? null;
}

/** No way of paying is chosen yet: A has to pick one before anything is sent. */
export const NO_MODE = 0;

/**
 * The way of paying a task to `agent` starts on: the other person pays
 * (Mode 1) where the agent offers that, or one of its free tasks is left
 * (12q), else none, so that A chooses. Never
 * the agent's `default_mode`: that is the other computer's word, and must
 * not be what selects a mode A pays for (Mode 2 or 3) for A (the M2-01
 * review).
 */
export function initialMode(agent: Pick<AgentSummary, "modes" | "starter">): number {
  return offeredModes(agent).includes(1) ? 1 : NO_MODE;
}

/**
 * The skill and payment choice of the earlier task, where the agent still
 * offers them. The way of paying is never the agent's default, and a mode
 * A pays for (Mode 2 or 3) is never filled in: a task sent before #434 may
 * have been paid by A only because the agent's default said so, so after
 * such a task A chooses again (`payAgain`). The other person paying is kept; a mode that is no longer
 * offered falls back as a new task starts (`initialMode`).
 */
export function resendChoices(
  task: Pick<TaskView, "skill_id" | "mode">,
  agent: Pick<AgentSummary, "skills" | "modes" | "starter" | "plain_chat">,
): { skillId: string; mode: number; skillChanged: boolean; modeChanged: boolean; payAgain: boolean } {
  const hasSkill = task.skill_id != null && agent.skills.some((s) => s.id === task.skill_id);
  const hasMode = offeredModes(agent).includes(task.mode);
  const payAgain = hasMode && paysForAi(task.mode);
  return {
    skillId: hasSkill ? (task.skill_id as string) : task.skill_id == null && plainChatOf(agent) !== "never" ? "" : (agent.skills[0]?.id ?? ""),
    mode: !hasMode ? initialMode(agent) : payAgain ? NO_MODE : task.mode,
    // A task sent without a skill stays so while plain questions are taken (#444); to an agent that has no skills it changed nothing.
    skillChanged: (task.skill_id != null && !hasSkill) || (task.skill_id == null && plainChatOf(agent) === "never" && agent.skills.length > 0),
    modeChanged: !hasMode,
    payAgain,
  };
}

/** Who pays for a follow-up: the earlier task's way, kept without asking, or a choice A has to make. */
export type FollowUpPay =
  | { ask: false; mode: number }
  /** `paid`: A paid for the earlier task. `gone`: its way of paying is no longer offered. */
  | { ask: true; modes: number[]; why: "paid" | "gone" };

/**
 * Who pays for a follow-up to `task`. The other person paying is kept
 * without asking while the agent still offers it. After a task A paid for
 * (Mode 2 or 3; sent before #434, it may have been so only by the agent's
 * default), or when the task's way of paying is no longer offered, A
 * chooses among what the agent offers now, with nothing selected.
 * `agent` null: the agent isn't known right now, so only the task's own
 * way of paying can be offered (the back end checks the send).
 */
export function followUpPay(task: Pick<TaskView, "mode">, agent: Pick<AgentSummary, "modes" | "starter"> | null): FollowUpPay {
  const offered = agent ? offeredModes(agent) : [task.mode];
  const has = offered.includes(task.mode);
  if (has && !paysForAi(task.mode)) return { ask: false, mode: task.mode };
  return { ask: true, modes: offered, why: has ? "paid" : "gone" };
}

// ---------- unsent drafts, strictly one per agent ----------

/** What the Send dialog keeps of an unsent task. Files aren't kept: a pick is good for one session. */
export interface Draft {
  prompt: string;
  skillId: string;
  /** What A chose (or the start, `initialMode`); `NO_MODE` for none. */
  mode: number;
  spend: string;
  minutes: number | null;
  turns: number | null;
}

/** The part of the Web Storage API drafts use. */
export type DraftStorage = Pick<Storage, "getItem" | "setItem" | "removeItem" | "key" | "length">;

/** Longer than any request that can be sent (32 KiB inline); a longer one isn't worth keeping. */
const DRAFT_MAX_CHARS = 64 * 1024;
/** An unsent draft is forgotten after two weeks: it may hold things A wouldn't leave lying around. */
export const DRAFT_TTL_MS = 14 * 24 * 60 * 60 * 1000;

/** Where drafts are kept: by the Rust side, in the data directory (lib/kept.ts, AD-10). */
function localDrafts(): DraftStorage | null {
  return kept;
}

const numberOrNull = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : null);

/**
 * The way of paying a stored draft holds. Drafts written before #434 could
 * hold a mode the agent's default had filled in, so only a draft marked
 * `ownMode` (every draft written since) gives back anything but "the other
 * person pays": never Mode 2 or 3, which A pays for.
 */
function draftMode(o: Record<string, unknown>): number {
  const mode = typeof o.mode === "number" && Number.isInteger(o.mode) ? o.mode : NO_MODE;
  return o.ownMode === true || mode === 1 ? mode : NO_MODE;
}

/** A stored draft, if it is readable and not older than the time to live. */
function parseDraft(raw: string | null, now: number): Draft | null {
  if (!raw) return null;
  try {
    const d: unknown = JSON.parse(raw);
    if (typeof d !== "object" || d === null) return null;
    const o = d as Record<string, unknown>;
    if (typeof o.prompt !== "string" || !o.prompt.trim() || o.prompt.length > DRAFT_MAX_CHARS) return null;
    if (typeof o.savedAt !== "number" || !(now - o.savedAt < DRAFT_TTL_MS)) return null;
    return {
      prompt: o.prompt,
      skillId: typeof o.skillId === "string" ? o.skillId : "",
      mode: draftMode(o),
      spend: typeof o.spend === "string" ? o.spend : "",
      minutes: numberOrNull(o.minutes),
      turns: numberOrNull(o.turns),
    };
  } catch {
    return null;
  }
}

/** The unsent draft for an agent, if one was kept, is still readable and hasn't expired. */
export function loadDraft(
  agentKey: string,
  storage: DraftStorage | null = localDrafts(),
  now: number = Date.now(),
): Draft | null {
  if (!storage || !agentKey) return null;
  try {
    return parseDraft(storage.getItem(DRAFT_PREFIX + agentKey), now);
  } catch {
    return null;
  }
}

/** Keep `draft` for an agent; a draft with no text removes the kept one. Never throws. */
export function saveDraft(
  agentKey: string,
  draft: Draft,
  storage: DraftStorage | null = localDrafts(),
  now: number = Date.now(),
): void {
  if (!storage || !agentKey) return;
  try {
    if (!draft.prompt.trim() || draft.prompt.length > DRAFT_MAX_CHARS) storage.removeItem(DRAFT_PREFIX + agentKey);
    else storage.setItem(DRAFT_PREFIX + agentKey, JSON.stringify({ ...draft, ownMode: true, savedAt: now }));
  } catch {
    // Full or blocked storage: the draft just isn't kept.
  }
}

/** Forget the draft for an agent (it was sent, or A started over). Never throws. */
export function clearDraft(agentKey: string, storage: DraftStorage | null = localDrafts()): void {
  if (!storage || !agentKey) return;
  try {
    storage.removeItem(DRAFT_PREFIX + agentKey);
  } catch {
    // Nothing to do.
  }
}

/**
 * Remove the drafts that have expired or can't be read. Nothing else: a
 * draft is never removed because an agent or device is missing from a list
 * (a list can be empty or short for many passing reasons, such as a backend
 * that couldn't start). Never throws.
 */
export function pruneDrafts(storage: DraftStorage | null = localDrafts(), now: number = Date.now()): void {
  dropDrafts((_, raw) => parseDraft(raw, now) === null, storage);
}

/**
 * The devices whose drafts go, on positive evidence only: each device in
 * `peers` that the list itself says has unpaired this computer.
 */
export function unpairedDevices(peers: PeerView[]): string[] {
  return peers.filter((p) => p.status === "unpaired_by_peer").map((p) => p.device_id);
}

/**
 * Remove the drafts written for agents of `devices` (their IDs): devices
 * that A just unpaired, or that unpaired this computer. An agent's key
 * starts with its device's ID. Never throws.
 */
export function clearDraftsOfDevices(devices: string[], storage: DraftStorage | null = localDrafts()): void {
  if (devices.length === 0) return;
  dropDrafts((agent) => devices.includes(agent.split("/")[0] ?? ""), storage);
}

/** Remove each stored draft that `stale` (given its agent key and stored text) says to. Never throws. */
function dropDrafts(stale: (agentKey: string, raw: string | null) => boolean, storage: DraftStorage | null): void {
  if (!storage) return;
  try {
    const keys: string[] = [];
    for (let i = 0; i < storage.length; i++) {
      const k = storage.key(i);
      if (k?.startsWith(DRAFT_PREFIX) && stale(k.slice(DRAFT_PREFIX.length), storage.getItem(k))) keys.push(k);
    }
    for (const k of keys) storage.removeItem(k);
  } catch {
    // Nothing to do.
  }
}

/**
 * What the Send dialog says when `restore_files` rejected (ui-contract § 2.12.2): `dialog_open` (another
 * confirmation of the app was open; nothing was asked), `busy` (this question was already open),
 * `task_changed`, `agent_unavailable`. Any other failure, an unknown code included, gets the general line.
 * `files` names the earlier task's files.
 */
export function restoreFailedNote(err: unknown, files: string): string {
  const code = typeof err === "object" && err !== null ? (err as { code?: unknown }).code : undefined;
  const again = "Attach again what the task needs.";
  switch (code) {
    case "dialog_open":
      return `Another confirmation was open, so the files from the earlier task (${files}) weren't attached. ${again}`;
    case "busy":
      return `The question about attaching the earlier task's files was already open, so they (${files}) weren't attached again. Answer it, then ${again.toLowerCase()}`;
    case "task_changed":
      return `That task changed meanwhile, so its files (${files}) weren't attached. ${again}`;
    case "agent_unavailable":
      return `This agent can't be sent to any more, so the files from the earlier task (${files}) weren't attached. ${again}`;
    default:
      return `The files from the earlier task (${files}) couldn't be attached again. ${again}`;
  }
}
