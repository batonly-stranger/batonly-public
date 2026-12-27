import { describe, expect, it } from "vitest";
import {
  keyLimitsErrorField,
  keyLimitsErrorText,
  keyLimitsProblem,
  keyLimitsSummary,
  keysLastLine,
  limitBackText,
  keysLastText,
  lifetimeFields,
  lifetimeSeconds,
  lifetimeWords,
  overCeiling,
  notSentOverCeilingText,
  overCeilingText,
  savedText,
  secondLook,
  spendSetText,
  stopConfirmText,
  timesLimit,
  UNREADABLE_TEXT,
  useCeilingLabel,
} from "./keyLimits";
import type { IpcError, KeyLimits } from "./types";

/** What `key_limits` answers before A has set anything. */
const limits: KeyLimits = {
  stored_unreadable: false,
  spend_usd: "10.00",
  lifetime_s: 172_800,
  min_spend_usd: "0.000001",
  max_spend_usd: "1000.00",
  min_lifetime_s: 93_600,
  max_lifetime_s: 2_678_400,
  default_spend_usd: "10.00",
  default_lifetime_s: 172_800,
};
const unreadable: KeyLimits = { ...limits, stored_unreadable: true };
const coded = (code: string, params: Record<string, unknown> = {}): IpcError => ({ code, params });

describe("a key's life in plain words", () => {
  it("says days and hours, never seconds", () => {
    expect(lifetimeWords(172_800)).toBe("2 days");
    expect(lifetimeWords(2_678_400)).toBe("31 days");
    // Under two days it is said in hours: the shortest life there is.
    expect(lifetimeWords(93_600)).toBe("26 hours");
    expect(lifetimeWords(86_400)).toBe("24 hours");
    expect(lifetimeWords(3600)).toBe("1 hour");
    expect(lifetimeWords(180_000)).toBe("2 days 2 hours");
    expect(lifetimeWords(100_000)).toBe("27 hours 46 minutes");
    expect(lifetimeWords(259_260)).toBe("3 days 1 minute");
    expect(lifetimeWords(45)).toBe("45 seconds");
    expect(lifetimeWords(Number.NaN)).toBe("—");
    expect(keysLastText(172_800)).toBe("Keys last up to 2 days");
  });

  it("sums the setting up in one line, or says it couldn't be read", () => {
    expect(keyLimitsSummary(limits)).toBe("$10.00 per task. Keys last up to 2 days.");
    expect(keyLimitsSummary({ ...limits, spend_usd: "2.5", lifetime_s: 93_600 })).toBe(
      "$2.50 per task. Keys last up to 26 hours.",
    );
    expect(keyLimitsSummary(unreadable)).toBe("Your limit couldn't be read. Set it again.");
    expect(UNREADABLE_TEXT).toBe("Your limit couldn't be read. Set it again.");
  });

  it("shows whole days as days and anything else in hours, and sends whole seconds", () => {
    expect(lifetimeFields(172_800)).toEqual({ amount: "2", unit: "days" });
    expect(lifetimeFields(93_600)).toEqual({ amount: "26", unit: "hours" });
    expect(lifetimeFields(100_000)).toEqual({ amount: "27.78", unit: "hours" });
    expect(lifetimeSeconds("2", "days")).toBe(172_800);
    expect(lifetimeSeconds(" 26 ", "hours")).toBe(93_600);
    expect(lifetimeSeconds("1.5", "days")).toBe(129_600);
    // Never a fraction of a second: the back end takes whole seconds only.
    expect(Number.isInteger(lifetimeSeconds("27.78", "hours"))).toBe(true);
    for (const bad of ["", "two", "-2", "2 days", "1e3", "."]) expect(lifetimeSeconds(bad, "days")).toBeNull();
  });
});

describe("what is wrong with a limit, by the back end's codes", () => {
  it("checks the values against the ranges the back end sent, with its own codes", () => {
    expect(keyLimitsProblem(limits, "25", 172_800)).toBeNull();
    expect(keyLimitsProblem(limits, " 1000.00 ", 2_678_400)).toBeNull();
    expect(keyLimitsProblem(limits, "0.000001", 93_600)).toBeNull();
    expect(keyLimitsProblem(limits, "ten", 172_800)).toEqual(coded("bad_amount", { field: "spend_usd" }));
    expect(keyLimitsProblem(limits, "$10", 172_800)).toEqual(coded("bad_amount", { field: "spend_usd" }));
    expect(keyLimitsProblem(limits, "10", null)).toEqual(coded("bad_amount", { field: "lifetime_s" }));
    expect(keyLimitsProblem(limits, "0", 172_800)).toEqual(
      coded("spend_ceiling_too_low", { field: "spend_usd", min_usd: "0.000001" }),
    );
    for (const over of ["1000.000001", "1000000"]) {
      expect(keyLimitsProblem(limits, over, 172_800)).toEqual(
        coded("spend_ceiling_too_high", { field: "spend_usd", max_usd: "1000.00" }),
      );
    }
    for (const life of [3600, 93_599, 2_678_401]) {
      expect(keyLimitsProblem(limits, "10", life)).toEqual(
        coded("lifetime_out_of_range", { field: "lifetime_s", min_s: 93_600, max_s: 2_678_400 }),
      );
    }
  });

  it("words every code of `set_key_limits` in the app's own words", () => {
    expect(keyLimitsErrorText(coded("bad_amount", { field: "spend_usd" }))).toBe(
      "Enter the limit as an amount in dollars, like 10.00.",
    );
    expect(keyLimitsErrorText(coded("bad_amount", { field: "lifetime_s" }))).toBe(
      "Enter how long a key lasts as a number, like 2.",
    );
    expect(keyLimitsErrorText(coded("spend_ceiling_too_low", { field: "spend_usd", min_usd: "0.000001" }))).toBe(
      "The limit has to be at least $0.000001.",
    );
    expect(keyLimitsErrorText(coded("spend_ceiling_too_high", { field: "spend_usd", max_usd: "1000.00" }))).toBe(
      "The limit can be at most $1000.00.",
    );
    expect(
      keyLimitsErrorText(coded("lifetime_out_of_range", { field: "lifetime_s", min_s: 93_600, max_s: 2_678_400 })),
    ).toBe("A key has to last between 26 hours and 31 days.");
    expect(keyLimitsErrorText(coded("store_failed"))).toBe(
      "Batonly couldn't read or save its own data. Check that the disk isn't full, then try again.",
    );
    expect(keyLimitsErrorText(coded("internal"))).toBe("Batonly ran into a problem of its own. Try again.");
    // A code this build doesn't know is named, never shown as an object.
    expect(keyLimitsErrorText(coded("something_new"))).toBe("Something went wrong (something_new).");
  });

  it("still says something sensible when a code comes without its figures", () => {
    expect(keyLimitsErrorText(coded("spend_ceiling_too_low"))).toBe("The limit has to be more than $0.");
    expect(keyLimitsErrorText(coded("spend_ceiling_too_high", { max_usd: 1000 }))).toBe("That limit is too high.");
    expect(keyLimitsErrorText(coded("lifetime_out_of_range", { min_s: "a day" }))).toBe(
      "A key can't last that long, or that short.",
    );
  });

  it("puts each problem next to the field it is about", () => {
    expect(keyLimitsErrorField(coded("bad_amount", { field: "spend_usd" }))).toBe("spend");
    expect(keyLimitsErrorField(coded("bad_amount", { field: "lifetime_s" }))).toBe("lifetime");
    expect(keyLimitsErrorField(coded("spend_ceiling_too_low"))).toBe("spend");
    expect(keyLimitsErrorField(coded("spend_ceiling_too_high"))).toBe("spend");
    expect(keyLimitsErrorField(coded("lifetime_out_of_range"))).toBe("lifetime");
    expect(keyLimitsErrorField(coded("store_failed"))).toBeNull();
    expect(keyLimitsErrorField(coded("internal"))).toBeNull();
  });
});

describe("running tasks a new limit may stop", () => {
  it("asks before saving, and says afterwards how many the back end stopped", () => {
    const stop = "may stop when you save this: Batonly switches off a key that doesn't fit the new limits.";
    expect(stopConfirmText(1)).toBe(`1 task you're paying for is running now and ${stop}`);
    expect(stopConfirmText(3)).toBe(`3 tasks you're paying for are running now and ${stop}`);
    expect(stopConfirmText(null)).toBe(`Tasks you're paying for that are running now ${stop}`);
    // A lower spending limit lowers the caps above it too: said only then.
    expect(stopConfirmText(1, "5")).toBe(
      `1 task you're paying for is running now and ${stop} Spending limits of running tasks above $5.00 are lowered to $5.00.`,
    );
    expect(savedText(0)).toBe("Saved. No running task was stopped.");
    expect(savedText(0, "5")).toBe(
      "Saved. No running task was stopped. Any running task set above $5.00 now has its limit lowered to $5.00.",
    );
    // The save only marks the keys: switching them off happens afterwards, so it is said as under way.
    expect(savedText(1)).toBe(
      "Saved. 1 running task may stop: Batonly is switching off a key that doesn't fit the new limits.",
    );
    expect(savedText(4, "5.00")).toBe(
      "Saved. 4 running tasks may stop: Batonly is switching off keys that don't fit the new limits. Any running task set above $5.00 now has its limit lowered to $5.00.",
    );
    expect(spendSetText("10")).toBe("Spend set to $10.00. Press the send button when ready.");
    expect(limitBackText(limits)).toBe("Limit: $10.00 per task. Press the send button when ready.");
    expect(limitBackText(unreadable)).toBe("Your limit couldn't be read. Set it again.");
    expect(limitBackText(null)).toBe("Press the send button when ready.");
  });
});

describe("the key life under its field", () => {
  it("states the stored life, and a typed one only as what saving makes it", () => {
    const range = { min: 93_600, max: 2_678_400 };
    expect(keysLastLine(172_800, null, range)).toBe("Keys last up to 2 days.");
    expect(keysLastLine(172_800, 172_800, range)).toBe("Keys last up to 2 days.");
    expect(keysLastLine(172_800, 259_200, range)).toBe("Keys last up to 2 days (after you save: 3 days).");
    // Outside what can be saved: only the stored life is said.
    expect(keysLastLine(172_800, 3600, range)).toBe("Keys last up to 2 days.");
    expect(keysLastLine(172_800, 365 * 86_400, range)).toBe("Keys last up to 2 days.");
    expect(keysLastLine(null, 259_200, range)).toBe("After you save, keys last up to 3 days.");
    expect(keysLastLine(null, 3600, range)).toBe("");
    expect(keysLastLine(null, null, range)).toBe("");
  });
});

describe("a second look before a much higher limit", () => {
  it("says how many times the current limit a new one is, from ten times on, exactly", () => {
    expect(timesLimit("10.00", "1000")).toBe(100);
    expect(timesLimit("10.00", "100.00")).toBe(10);
    expect(timesLimit("10.00", "99.999999")).toBeNull();
    expect(timesLimit("10.00", "259.99")).toBe(25);
    expect(timesLimit("0.000001", "1000.00")).toBe(1_000_000_000);
    expect(timesLimit("10.00", "5")).toBeNull();
    // Nothing to compare.
    expect(timesLimit("0", "5")).toBeNull();
    expect(timesLimit("lots", "5")).toBeNull();
    expect(timesLimit("10.00", "")).toBeNull();
  });

  it("asks about a limit or a key life ten or more times the current one, and a key life typed in another unit", () => {
    const next = (spend_usd: string, lifetime_s = limits.lifetime_s) => ({ spend_usd, lifetime_s });
    expect(secondLook(limits, next("1000"), false)).toEqual([
      "That's 100x your current limit: $1000.00 per task, up from $10.00.",
    ]);
    expect(secondLook(limits, next("99.99"), false)).toEqual([]);
    expect(secondLook(limits, next("9"), false)).toEqual([]);
    // 2 days shown; "19" typed and the unit left on days, or changed to hours with the number left alone.
    expect(secondLook(limits, next("10.00", 19 * 86_400), false)).toEqual([]);
    expect(secondLook(limits, next("10.00", 48 * 3600), true)).toEqual([]);
    expect(secondLook(limits, next("10.00", 30 * 3600), true)).toEqual([
      "Keys would last up to 30 hours. Now they last up to 2 days.",
    ]);
    // A key life ten or more times the current one, in the same unit or another: said as how many times.
    expect(secondLook(limits, next("10.00", 20 * 86_400), false)).toEqual([
      "That's 10x how long keys last now: up to 20 days, up from 2 days.",
    ]);
    expect(secondLook(limits, next("10.00", 26 * 86_400), false)).toEqual([
      "That's 13x how long keys last now: up to 26 days, up from 2 days.",
    ]);
    expect(secondLook({ ...limits, lifetime_s: 93_600 }, next("100", 26 * 86_400), true)).toEqual([
      "That's 10x your current limit: $100.00 per task, up from $10.00.",
      "That's 24x how long keys last now: up to 26 days, up from 26 hours.",
    ]);
    // Shorter, however much: lowering is asked about with the tasks it may stop, not here.
    expect(secondLook({ ...limits, lifetime_s: 26 * 86_400 }, next("10.00", 2 * 86_400), false)).toEqual([]);
    // Nothing to compare with: the sheet already says the values are only suggestions.
    expect(secondLook(unreadable, next("1000", 30 * 3600), true)).toEqual([]);
  });
});

describe("a send above A's own limit", () => {
  it("is only ever about a mode A pays for, and compares the money exactly", () => {
    expect(overCeiling(2, "20", "10.00")).toBe("10.00");
    expect(overCeiling(3, "10.000001", "10.00")).toBe("10.00");
    expect(overCeiling(2, "10", "10.00")).toBeNull();
    expect(overCeiling(2, "9.99", "10.00")).toBeNull();
    // The other person pays: there is no spend of A's.
    expect(overCeiling(1, "20", "10.00")).toBeNull();
    expect(overCeiling(0, "20", "10.00")).toBeNull();
    // Nothing to compare: the back end decides.
    expect(overCeiling(2, "lots", "10.00")).toBeNull();
    expect(overCeiling(2, "20", null)).toBeNull();
    expect(overCeiling(2, "20", "plenty")).toBeNull();
  });

  it("says so in the same words wherever it comes from, with the limit to take", () => {
    expect(overCeilingText("10.00")).toBe("That's more than your spending limit per task ($10.00).");
    expect(overCeilingText("5")).toBe("That's more than your spending limit per task ($5.00).");
    expect(overCeilingText(null)).toBe("That's more than your spending limit per task.");
    expect(notSentOverCeilingText("10.00")).toBe("Not sent. That's more than your spending limit per task ($10.00).");
    expect(useCeilingLabel("10.00")).toBe("Use $10.00");
    expect(useCeilingLabel("2.5")).toBe("Use $2.50");
  });
});
