import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  FEEDBACK_GOES,
  FEEDBACK_HOLDS,
  FEEDBACK_MAX_CHARS,
  feedbackCount,
  feedbackErrorText,
  feedbackReady,
} from "./feedback";

describe("feedback words and rules", () => {
  it("the limit is the one the app enforces", () => {
    const rust = readFileSync(new URL("../../src-tauri/src/feedback.rs", import.meta.url), "utf8");
    const m = /pub const TEXT_MAX_CHARS: usize = (\d+);/.exec(rust);
    expect(Number(m?.[1])).toBe(FEEDBACK_MAX_CHARS);
  });

  it("is ready for some text and not for blank or too long text", () => {
    expect(feedbackReady("")).toBe(false);
    expect(feedbackReady("  \n ")).toBe(false);
    expect(feedbackReady("hi")).toBe(true);
    expect(feedbackReady("a".repeat(FEEDBACK_MAX_CHARS))).toBe(true);
    expect(feedbackReady("a".repeat(FEEDBACK_MAX_CHARS + 1))).toBe(false);
    // Counted in characters, as the app counts: an emoji is one.
    expect(feedbackReady("\u{1F600}".repeat(FEEDBACK_MAX_CHARS))).toBe(true);
  });

  it("counts what is trimmed, in characters", () => {
    expect(feedbackCount("  abc ")).toBe("3 of 2,000");
    expect(feedbackCount("\u{1F600}")).toBe("1 of 2,000");
  });

  it("words each code, and an unknown one plainly", () => {
    expect(feedbackErrorText({ code: "feedback_empty", params: {} })).toBe("Write something first.");
    expect(feedbackErrorText({ code: "feedback_too_long", params: { max: 2000 } })).toContain("2,000");
    expect(feedbackErrorText({ code: "feedback_hidden_text", params: {} })).toContain("can't be seen");
    expect(feedbackErrorText({ code: "feedback_has_secret", params: {} })).toContain("an invite link");
    expect(feedbackErrorText({ code: "feedback_preview_changed", params: {} })).toContain("Show what will be sent");
    expect(feedbackErrorText({ code: "open_failed", params: { url: "https://github.com/x/y/issues/new" } })).toContain(
      "https://github.com/x/y/issues/new",
    );
    expect(feedbackErrorText({ code: "open_failed", params: {} })).toBe("Batonly couldn't open your browser.");
    expect(feedbackErrorText("boom")).toBe("Something went wrong. Try again.");
    expect(feedbackErrorText(null)).toBe("Something went wrong. Try again.");
  });

  it("says what is included, and offers no logs", () => {
    expect(FEEDBACK_HOLDS).toContain("no keys");
    expect(FEEDBACK_HOLDS).toContain("no logs");
    // Truthful about the address: GitHub gets the text on open, history keeps it.
    expect(FEEDBACK_GOES).toContain("doesn't upload anything itself");
    expect(FEEDBACK_GOES).toContain("GitHub receives the text as soon as the page opens");
    expect(FEEDBACK_GOES).toContain("browser history");
    expect(FEEDBACK_GOES).toContain("press Submit");
    expect(FEEDBACK_GOES).not.toMatch(/sends nothing|Nothing is sent/);
  });
});
