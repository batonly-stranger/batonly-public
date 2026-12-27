import { describe, expect, it } from "vitest";
import { CANT_SHOW_WAITING, CHECK_AGAIN, handUnreadable } from "./handUnreadable";

describe("the line for an unreadable approvals list (C46, Dee)", () => {
  it("keeps Dee's words", () => {
    expect(CANT_SHOW_WAITING).toBe("Batonly can't show the cards waiting for your answer right now.");
    expect(CHECK_AGAIN).toBe("Check again");
  });

  it("shows only while the list cannot be read", () => {
    expect(handUnreadable(null, null)).toBe(false);
    expect(handUnreadable(undefined, { askEachTask: true, cardsWaiting: 3 })).toBe(false);
    expect(handUnreadable("", null)).toBe(false);
  });

  it("is left out only when the switch reads off and the count reads zero", () => {
    expect(handUnreadable("x", { askEachTask: false, cardsWaiting: 0 })).toBe(false);
    expect(handUnreadable("x", { askEachTask: true, cardsWaiting: 0 })).toBe(true);
    // A card made to wait by a grant from the CLI, with the switch off.
    expect(handUnreadable("x", { askEachTask: false, cardsWaiting: 1 })).toBe(true);
  });

  it("never takes what could not be read as off or as zero", () => {
    expect(handUnreadable("x", null)).toBe(true);
    expect(handUnreadable("x", { askEachTask: null, cardsWaiting: 0 })).toBe(true);
    expect(handUnreadable("x", { askEachTask: false, cardsWaiting: null })).toBe(true);
    expect(handUnreadable("x", { askEachTask: null, cardsWaiting: null })).toBe(true);
  });
});
