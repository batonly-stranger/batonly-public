// C49 (#1450, Dee, 15 Dec): in the box of a friend who uses the Batonly app, a re-check that marked the owner unchecked
// says "No cards go between you and your friend until a six-word check passes.", never the old "This computer now
// treats … as not verified" sentence. Part 5: only the no-name form, as a name the other device sent is never the
// owner's first name.
import { describe, expect, it } from "vitest";
import { noCardsLine, outcome } from "./reverify";

describe("the friend app's line after a re-check that marked the owner unchecked", () => {
  it("says your friend, never a name", () => {
    expect(noCardsLine()).toBe("No cards go between you and your friend until a six-word check passes.");
  });

  it("is what a flagged end says, and the old sentence is gone", () => {
    const o = outcome({ outcome: "mismatch", by_peer: false, flagged: true, peer_warning: undefined }, true);
    expect(o.flagged).toBe("No cards go between you and your friend until a six-word check passes.");
    expect(o.flagged).not.toContain("not verified");
    expect(outcome({ outcome: "mismatch", by_peer: false, flagged: false, peer_warning: undefined }).flagged).toBeNull();
  });
});
