// Words and checks for Settings → AI billing → "Spending limit per task":
// A's own ceiling on every key a task they pay for gets (M2-01). The Rust
// side sends codes and data (src-tauri/src/key_limits.rs); every sentence
// is written here. Tested in keyLimits.test.ts.

import { paysForAi } from "./billing";
import { isUsd, usd, usdBelow } from "./format";
import type { IpcError, KeyLimits } from "./types";

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/**
 * How long a key lasts, in plain words: 172800 → "2 days", 93600 →
 * "26 hours", 180000 → "2 days 2 hours". Under two days it is said in
 * hours, as the shortest life there is (26 hours) reads best that way.
 */
export function lifetimeWords(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  let left = Math.floor(seconds);
  if (left < 60) return count(left, "second", "seconds");
  const parts: string[] = [];
  const take = (size: number, one: string, many: string) => {
    const n = Math.floor(left / size);
    left -= n * size;
    if (n > 0) parts.push(count(n, one, many));
  };
  if (left >= 2 * 86_400) take(86_400, "day", "days");
  take(3600, "hour", "hours");
  take(60, "minute", "minutes");
  return parts.join(" ");
}

/** "Keys last up to 2 days". */
export function keysLastText(seconds: number): string {
  return `Keys last up to ${lifetimeWords(seconds)}`;
}

/**
 * The key life under its field: the one stored, as a fact, and the one typed
 * only as what saving would make it ("Keys last up to 2 days (after you
 * save: 3 days)."). `stored` null: none could be read, so only what saving
 * sets is said. A typed life is said only when it can be saved: a number
 * within `range` (the back end's `min_lifetime_s`..`max_lifetime_s`).
 */
export function keysLastLine(
  stored: number | null,
  typed: number | null,
  range: { min: number; max: number },
): string {
  const valid = typed !== null && typed >= range.min && typed <= range.max ? typed : null;
  if (stored === null) return valid === null ? "" : `After you save, keys last up to ${lifetimeWords(valid)}.`;
  const after = valid !== null && valid !== stored ? ` (after you save: ${lifetimeWords(valid)})` : "";
  return `${keysLastText(stored)}${after}.`;
}

/** The setting in one line: "$10.00 per task. Keys last up to 2 days." */
export function keyLimitsSummary(limits: KeyLimits): string {
  if (limits.stored_unreadable) return UNREADABLE_TEXT;
  return `${usd(limits.spend_usd)} per task. ${keysLastText(limits.lifetime_s)}.`;
}

/** Shown wherever the stored limit couldn't be read: the values with it are only suggestions. */
export const UNREADABLE_TEXT = "Your limit couldn't be read. Set it again.";

// ---------- the lifetime field: a number and a unit ----------

export type LifetimeUnit = "hours" | "days";
const UNIT_S: Record<LifetimeUnit, number> = { hours: 3600, days: 86_400 };

/** What the lifetime field starts on: whole days as days, anything else in hours. */
export function lifetimeFields(seconds: number): { amount: string; unit: LifetimeUnit } {
  if (seconds > 0 && seconds % 86_400 === 0) return { amount: String(seconds / 86_400), unit: "days" };
  return { amount: String(Math.round((seconds / 3600) * 100) / 100), unit: "hours" };
}

/** The lifetime the field stands for, in whole seconds (what the back end takes); null if it isn't a number. */
export function lifetimeSeconds(amount: string, unit: LifetimeUnit): number | null {
  const text = amount.trim();
  if (!/^[0-9]+(\.[0-9]+)?$/.test(text)) return null;
  const s = Math.round(Number(text) * UNIT_S[unit]);
  return Number.isSafeInteger(s) ? s : null;
}

// ---------- checks, with the back end's codes ----------

/**
 * What `set_key_limits` would refuse about these values, as the code it
 * would give, checked here first with the ranges the back end sent: A is
 * asked about running tasks only for a limit that can be saved. The back
 * end checks again.
 */
export function keyLimitsProblem(limits: KeyLimits, spend: string, lifetimeS: number | null): IpcError | null {
  const s = spend.trim();
  if (!isUsd(s)) return { code: "bad_amount", params: { field: "spend_usd" } };
  if (lifetimeS === null) return { code: "bad_amount", params: { field: "lifetime_s" } };
  if (usdBelow(s, limits.min_spend_usd)) {
    return { code: "spend_ceiling_too_low", params: { field: "spend_usd", min_usd: limits.min_spend_usd } };
  }
  if (usdBelow(limits.max_spend_usd, s)) {
    return { code: "spend_ceiling_too_high", params: { field: "spend_usd", max_usd: limits.max_spend_usd } };
  }
  if (lifetimeS < limits.min_lifetime_s || lifetimeS > limits.max_lifetime_s) {
    return {
      code: "lifetime_out_of_range",
      params: { field: "lifetime_s", min_s: limits.min_lifetime_s, max_s: limits.max_lifetime_s },
    };
  }
  return null;
}

/** Which field a problem is about, so it is said next to it. */
export function keyLimitsErrorField(error: IpcError): "spend" | "lifetime" | null {
  switch (error.code) {
    case "spend_ceiling_too_low":
    case "spend_ceiling_too_high":
      return "spend";
    case "lifetime_out_of_range":
      return "lifetime";
    case "bad_amount":
      return error.params.field === "lifetime_s" ? "lifetime" : "spend";
    default:
      return null;
  }
}

/** What went wrong with reading or saving the limit, in plain words (family `key_limits`). */
export function keyLimitsErrorText(error: IpcError): string {
  const p = error.params;
  const amount = (v: unknown) => (typeof v === "string" && isUsd(v) ? usd(v) : null);
  const time = (v: unknown) => (typeof v === "number" && v >= 0 ? lifetimeWords(v) : null);
  switch (error.code) {
    case "bad_amount":
      return p.field === "lifetime_s"
        ? "Enter how long a key lasts as a number, like 2."
        : "Enter the limit as an amount in dollars, like 10.00.";
    case "spend_ceiling_too_low": {
      const min = amount(p.min_usd);
      return min ? `The limit has to be at least ${min}.` : "The limit has to be more than $0.";
    }
    case "spend_ceiling_too_high": {
      const max = amount(p.max_usd);
      return max ? `The limit can be at most ${max}.` : "That limit is too high.";
    }
    case "lifetime_out_of_range": {
      const min = time(p.min_s);
      const max = time(p.max_s);
      return min && max
        ? `A key has to last between ${min} and ${max}.`
        : "A key can't last that long, or that short.";
    }
    case "store_failed":
      return "Batonly couldn't read or save its own data. Check that the disk isn't full, then try again.";
    case "internal":
      return "Batonly ran into a problem of its own. Try again.";
    default:
      return `Something went wrong (${error.code}).`;
  }
}

// ---------- running tasks a lower limit stops ----------

/**
 * What saving does to unfinished tasks A pays for when the spending limit
 * goes down to `limit`: the back end lowers their spend caps above it to it
 * (`own_caps.rs`, `key_ceiling_pass`). Said only for a lower spending limit,
 * never for a change of the key life alone.
 */
export function capsLoweredText(limit: string): string {
  // The save doesn't say whether any cap was above it, so this says "any".
  return `Any running task set above ${usd(limit)} now has its limit lowered to ${usd(limit)}.`;
}

/**
 * The question before saving a limit that may stop running tasks (`n` null:
 * they couldn't be counted). `loweredTo`: the new spending limit, when it
 * goes down.
 */
export function stopConfirmText(n: number | null, loweredTo: string | null = null): string {
  const which =
    n === null
      ? "Tasks you're paying for that are running now may stop"
      : n === 1
        ? "1 task you're paying for is running now and may stop"
        : `${n} tasks you're paying for are running now and may stop`;
  const caps = loweredTo ? ` Spending limits of running tasks above ${usd(loweredTo)} are lowered to ${usd(loweredTo)}.` : "";
  return `${which} when you save this: Batonly switches off a key that doesn't fit the new limits.${caps}`;
}

// ---------- a second look before a much higher limit ----------

/** From how many times the limit set now a new one is looked at twice. */
export const SECOND_LOOK_TIMES = 10;

/**
 * How many times the amount `now` the amount `next` is (whole, rounded
 * down), when that is `SECOND_LOOK_TIMES` or more; null when it is less, or
 * either isn't an amount. Exact, as money is never a float.
 */
export function timesLimit(now: string, next: string): number | null {
  if (!isUsd(now) || !isUsd(next)) return null;
  const pico = (x: string) => {
    const [whole, frac = ""] = x.trim().split(".");
    return BigInt(whole || "0") * 10n ** 12n + BigInt((frac + "000000000000").slice(0, 12));
  };
  const from = pico(now);
  if (from <= 0n) return null;
  const times = pico(next) / from;
  return times >= BigInt(SECOND_LOOK_TIMES) ? Number(times) : null;
}

/**
 * What A is asked to look at again before a limit is saved, one sentence
 * each: a spending limit ten or more times the one set now, a key life ten
 * or more times the one set now, and a key life typed in another unit than
 * it was shown in (hours for days is a slip that is easy to make). Nothing for a limit that couldn't be read: there
 * is nothing to compare with, and the sheet already says so.
 */
export function secondLook(
  now: KeyLimits,
  next: { spend_usd: string; lifetime_s: number },
  unitChanged: boolean,
): string[] {
  if (now.stored_unreadable) return [];
  const look: string[] = [];
  const times = timesLimit(now.spend_usd, next.spend_usd);
  if (times !== null) {
    look.push(`That's ${times}x your current limit: ${usd(next.spend_usd)} per task, up from ${usd(now.spend_usd)}.`);
  }
  const longer = now.lifetime_s > 0 ? Math.floor(next.lifetime_s / now.lifetime_s) : 0;
  if (longer >= SECOND_LOOK_TIMES) {
    look.push(
      `That's ${longer}x how long keys last now: up to ${lifetimeWords(next.lifetime_s)}, up from ${lifetimeWords(now.lifetime_s)}.`,
    );
  } else if (unitChanged && next.lifetime_s !== now.lifetime_s) {
    look.push(
      `Keys would last up to ${lifetimeWords(next.lifetime_s)}. Now they last up to ${lifetimeWords(now.lifetime_s)}.`,
    );
  }
  return look;
}

/**
 * What saving did, from the back end's count of running tasks with a key
 * that doesn't fit the new limits (too much to spend, too long a life, or
 * a task cap lowered). The save only marks those keys to be switched off;
 * that is done afterwards, with OpenRouter, so it is said as under way, and
 * the task may yet go on with a new key within the limits. `loweredTo`: the
 * new spending limit when it went down, whose lowered caps are said too
 * (`capsLoweredText`), with or without a task to stop.
 */
export function savedText(tasksStopping: number, loweredTo: string | null = null): string {
  const caps = loweredTo ? ` ${capsLoweredText(loweredTo)}` : "";
  if (!(tasksStopping > 0)) return `Saved. No running task was stopped.${caps}`;
  return tasksStopping === 1
    ? `Saved. 1 running task may stop: Batonly is switching off a key that doesn't fit the new limits.${caps}`
    : `Saved. ${tasksStopping} running tasks may stop: Batonly is switching off keys that don't fit the new limits.${caps}`;
}

/** Said once A took the limit in one click (`useCeilingLabel`): the focus lands here, where Enter sends nothing. */
export function spendSetText(spendUsd: string): string {
  return `Spend set to ${usd(spendUsd)}. Press the send button when ready.`;
}

/**
 * Said once the limit's sheet closed, with the limit as read again (null:
 * not read): the focus lands here, where Enter sends nothing, so an Enter
 * held through the sheet closing never sends. A limit that still can't be
 * read is said as such: nothing A pays for can be sent until it is set.
 */
export function limitBackText(limits: KeyLimits | null): string {
  if (limits === null) return "Press the send button when ready.";
  if (limits.stored_unreadable) return UNREADABLE_TEXT;
  return `Limit: ${usd(limits.spend_usd)} per task. Press the send button when ready.`;
}

// ---------- a send above the limit ----------

/**
 * A's own limit (`ceilingUsd`), when a send in `mode` asking to spend
 * `spend` is above it; null when it isn't, or nothing can be compared. Only
 * modes A pays for have a spend of A's.
 */
export function overCeiling(mode: number, spend: string, ceilingUsd: string | null | undefined): string | null {
  if (!paysForAi(mode) || !ceilingUsd || !isUsd(ceilingUsd) || !isUsd(spend)) return null;
  return usdBelow(ceilingUsd, spend) ? ceilingUsd.trim() : null;
}

/** Said for a spend above A's own limit, before sending and for the back end's refusal (`spend_over_ceiling`) alike. */
export function overCeilingText(ceilingUsd: string | null): string {
  return ceilingUsd && isUsd(ceilingUsd)
    ? `That's more than your spending limit per task (${usd(ceilingUsd)}).`
    : "That's more than your spending limit per task.";
}

/** Said when A presses Send above their own limit: nothing went out. */
export function notSentOverCeilingText(ceilingUsd: string | null): string {
  return `Not sent. ${overCeilingText(ceilingUsd)}`;
}

/** The one-click way out: "Use $10.00". */
export function useCeilingLabel(ceilingUsd: string): string {
  return `Use ${usd(ceilingUsd)}`;
}
