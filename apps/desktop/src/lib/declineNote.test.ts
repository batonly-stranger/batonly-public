import { describe, expect, it } from "vitest";
import {
  CONNECTOR_AGENT_FAILED_DETAIL,
  CONNECTOR_DECLINED_DETAIL,
  declineNote,
  limitNote,
  noteCounter,
  noteLength,
  noteToSend,
  trimNote,
} from "./declineNote";

describe("B's note on a decline (#407)", () => {
  it("trims as the connector does (Rust's White_Space), not as JavaScript's trim", () => {
    // U+0085 is white space to Rust, not to JavaScript; U+FEFF the other way round.
    expect(trimNote("\u0085 note 　\n")).toBe("note");
    expect(trimNote("﻿note")).toBe("﻿note");
    expect(noteToSend(" \n\t ")).toBeUndefined();
    expect(noteToSend(" a\nb ")).toBe("a\nb");
  });

  it("counts characters, not UTF-16 units", () => {
    expect(noteLength("😀😀")).toBe(2);
    expect(noteCounter("😀".repeat(400))).toBeNull();
    expect(noteCounter("😀".repeat(401))).toBe("401 of 500 characters");
  });

  it("takes nothing more once full, and cuts a paste at the limit", () => {
    const full = "a".repeat(500);
    expect(limitNote(full, full + "b")).toBe(full);
    expect(limitNote("", " " + "c".repeat(600))).toBe(" " + "c".repeat(500));
    expect(limitNote("x", "x\n\n")).toBe("x\n\n");
  });

  it("cuts a paste over a full note at the limit instead of dropping it", () => {
    const full = "a".repeat(500);
    // Select all, paste something longer: its first 500 characters stay.
    expect(limitNote(full, "😀".repeat(600))).toBe("😀".repeat(500));
    // Part of the note replaced by a longer paste: cut, not undone.
    const cut = limitNote(full, "a".repeat(10) + "b".repeat(600));
    expect(cut).toBe("a".repeat(10) + "b".repeat(490));
    // Text put in anywhere in a full note, nothing replaced, is still not taken.
    expect(limitNote(full, "a".repeat(250) + "zz" + "a".repeat(250))).toBe(full);
    expect(limitNote(full, "b" + full)).toBe(full);
  });

  it("reads a note only from an approval_denied that isn't the connector's own line", () => {
    const t = (reason: string | null, status_message: string | null) => ({ reason, status_message });
    expect(declineNote(t("approval_denied", "Not today."))).toBe("Not today.");
    expect(declineNote(t("approval_denied", "B declined the task"))).toBeNull();
    expect(declineNote(t("approval_denied", "B's agent failed the task"))).toBeNull();
    // The connector's fixed lines, pinned on the connector side by
    // drive.rs `declined_and_failed_details_match_the_desktop`.
    expect(CONNECTOR_DECLINED_DETAIL).toBe("B declined the task");
    expect(CONNECTOR_AGENT_FAILED_DETAIL).toBe("B's agent failed the task");
    expect(declineNote(t("approval_timeout", "Not today."))).toBeNull();
    expect(declineNote(t("approval_denied", null))).toBeNull();
    const long = declineNote(t("approval_denied", "z".repeat(10_000)))!;
    expect(Array.from(long)).toHaveLength(500);
    expect(long.endsWith("…")).toBe(true);
  });
});
