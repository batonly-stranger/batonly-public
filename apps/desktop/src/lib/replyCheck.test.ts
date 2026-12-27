import { describe, expect, it } from "vitest";
import { REPLY_CHECK_CLAIM, replyCheckApprovalNotes, replyCheckClaim, replyCheckTaskNote, replyClass } from "./replyCheck";

describe("reply check, dark by default", () => {
  it("shows nothing when no field is set (an older B)", () => {
    expect(replyCheckTaskNote({})).toBeNull();
    expect(replyCheckTaskNote(null)).toBeNull();
    expect(replyCheckTaskNote({ reply_withheld: false, reply_would_withhold: false })).toBeNull();
    expect(replyCheckApprovalNotes({})).toEqual([]);
    expect(replyCheckApprovalNotes(undefined)).toEqual([]);
    expect(replyCheckApprovalNotes({ requester_withheld_24h: 0, reply_check_repeat: false })).toEqual([]);
  });
  it("a class alone, with neither flag, shows nothing", () => {
    expect(replyCheckTaskNote({ reply_withheld_class: "verbatim" })).toBeNull();
  });
  it("words the two states apart", () => {
    expect(replyCheckTaskNote({ reply_withheld: true, reply_withheld_class: "verbatim" })).toBe(
      "A reply was withheld (verbatim). It was not delivered.",
    );
    expect(replyCheckTaskNote({ reply_would_withhold: true, reply_withheld_class: "ledger" })).toBe(
      "A reply would have been withheld (ledger). It was delivered.",
    );
    expect(replyCheckTaskNote({ reply_withheld: true })).toBe("A reply was withheld. It was not delivered.");
  });
  it("an unknown class reads other, never as sent", () => {
    expect(replyClass("from_a_later_build")).toBe("other");
    expect(replyClass(undefined)).toBe("other");
    expect(replyClass("secret")).toBe("secret");
    expect(replyCheckTaskNote({ reply_withheld: true, reply_withheld_class: "<b>x</b>" })).toBe(
      "A reply was withheld (other). It was not delivered.",
    );
  });
  it("approval: count and repeat pause", () => {
    expect(replyCheckApprovalNotes({ requester_withheld_24h: 1 })).toEqual([
      "1 reply to this person was withheld in the last 24 hours.",
    ]);
    expect(replyCheckApprovalNotes({ requester_withheld_24h: 3, reply_check_repeat: true })).toEqual([
      "3 replies to this person were withheld in the last 24 hours.",
      "Replies to this person were withheld repeatedly, so their tasks now ask you first.",
    ]);
    expect(replyCheckApprovalNotes({ requester_withheld_24h: -2 })).toEqual([]);
    expect(replyCheckApprovalNotes({ requester_withheld_24h: 1.5 })).toEqual([]);
  });
});

describe("the card claim", () => {
  it("is Sam's approved wording, exactly", () => {
    expect(REPLY_CHECK_CLAIM).toBe(
      "Replies are checked before they are sent. A reply that copies a skill's text word for word, or contains one of its codes as written, is withheld. This check can be evaded: a requester can still learn a skill's content from answers that reword, translate, re-encode or split it. Do not put passwords or keys in a shared skill.",
    );
    expect(REPLY_CHECK_CLAIM).not.toMatch(/never leaves/i);
  });
  it("shows in Mode 1 only, and only when B reports the check active", () => {
    expect(replyCheckClaim(1, true)).toBe(REPLY_CHECK_CLAIM);
    expect(replyCheckClaim(1, false)).toBeNull();
    expect(replyCheckClaim(2, true)).toBeNull();
    expect(replyCheckClaim(3, true)).toBeNull();
  });
});
