import { describe, expect, it } from "vitest";
import { ONE_CARD_STILL_WAITS, stillWaitLine } from "./askEachTask";

describe("stillWaitLine (C23, N24; Dee's words)", () => {
  it("one card", () => {
    expect(ONE_CARD_STILL_WAITS).toBe("1 card still waits for you.");
    expect(stillWaitLine(1)).toBe("1 card still waits for you.");
  });

  it("two cards or more, with the real number", () => {
    expect(stillWaitLine(2)).toBe("2 cards still wait for you.");
    expect(stillWaitLine(7)).toBe("7 cards still wait for you.");
  });

  it("no card waiting: no line", () => {
    expect(stillWaitLine(0)).toBeNull();
  });

  it("a count that could not be read: no line", () => {
    for (const n of [null, undefined, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(stillWaitLine(n)).toBeNull();
    }
  });
});
