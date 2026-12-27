// C16 part 2: the AI key box's words are Dee's, exactly, and each choice of line is made in one place.
import { describe, expect, it } from "vitest";
import * as W from "./aiKey";

describe("the AI key box's words (C16 part 2)", () => {
  it("the cost line carries the card limit from Rust, and the short form has no figure", () => {
    expect(W.costLine("long", "0.50")).toBe(
      "You pay OpenRouter for what your friends' cards use, from credit you add in advance: a few cents a card, and at most US$0.50 each time a friend passes one. You can set a spending limit on the key when you make it.",
    );
    expect(W.costLine("long", "1.25")).toContain("at most US$1.25 each time");
    expect(W.costLine("short", "0.50")).toBe("You pay OpenRouter for what your friends' cards use, from credit you add in advance: a few cents a card.");
  });

  it("the one-friend-at-a-time line is OpenClaw's last, and Hermes' last says no link is copied", () => {
    expect(W.LAST_LINES.openclaw.at(-1)).toBe("Without a key, your agent serves one friend at a time.");
    expect(W.LAST_LINES.hermes).toEqual(["Without a key, your agent can't take friends' cards, so no link is copied."]);
  });

  it("a refused key, a key this computer couldn't keep, and a setup that kept it out each have their line", () => {
    for (const code of ["share_ai_key_refused", "share_key_bad_format"]) {
      expect(W.saveErrorText({ code }, "copy")).toBe(W.REFUSED);
      expect(W.keyKept({ code })).toBe(false);
    }
    for (const e of [{ code: "share_key_write_failed" }, { code: "internal" }, new Error("sk-or-v1-x"), null]) {
      expect(W.saveErrorText(e, "copy")).toBe("Batonly couldn't save the key on this computer, so no link was copied. Try again.");
      expect(W.saveErrorText(e, "save")).toBe("Batonly couldn't save the key on this computer. Try again.");
      expect(W.saveErrorText(e, "change")).toBe("Batonly couldn't save the new key on this computer, so your old key is still in use. Try again.");
      expect(W.keyKept(e)).toBe(true);
    }
    // A setup file changed by hand is not promised a "Try again".
    expect(W.saveErrorText({ code: "share_config_changed" }, "save")).not.toContain("Try again");
    expect(W.keyKept({ code: "share_config_changed" })).toBe(false);
  });

  it("the removal's text names friends when someone has access, Hermes and OpenClaw alike (C16 part 3)", () => {
    const stays = "The key stays valid on OpenRouter until you delete it there.";
    for (const runtime of ["hermes", "openclaw"] as const) {
      expect(W.removeText(runtime, true)).toBe(`Your friends can't use your agent until you add a key again. ${stays}`);
      expect(W.removeText(runtime, false)).toBe(stays);
    }
  });

  it("no line the box shows is empty", () => {
    for (const l of [...W.FIRST_LINES.openclaw, ...W.FIRST_LINES.hermes, ...W.LAST_LINES.openclaw, ...W.LAST_LINES.hermes]) expect(l).not.toBe("");
  });
});
