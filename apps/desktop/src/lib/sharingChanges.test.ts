import { describe, expect, it } from "vitest";
import {
  OPENCLAW_SHARING_CHANGES,
  OPENCLAW_SHARING_CHANGES_WITH_TOOLS,
  sharingChangesLine,
} from "./sharingChanges";

describe("sharingChangesLine", () => {
  it("says the OpenClaw sentence for OpenClaw only", () => {
    expect(sharingChangesLine("openclaw", false)).toBe(OPENCLAW_SHARING_CHANGES);
    expect(sharingChangesLine("hermes", false)).toBeNull();
    expect(sharingChangesLine("hermes", true)).toBeNull();
  });
  it("adds the optional plugin tools only when the tool profile was really removed", () => {
    expect(sharingChangesLine("openclaw", true)).toBe(OPENCLAW_SHARING_CHANGES_WITH_TOOLS);
    expect(OPENCLAW_SHARING_CHANGES).not.toContain("optional tools");
    expect(OPENCLAW_SHARING_CHANGES_WITH_TOOLS).toContain("the optional tools that plugins add");
  });
  it("never names Codex and always promises to put it back", () => {
    for (const s of [OPENCLAW_SHARING_CHANGES, OPENCLAW_SHARING_CHANGES_WITH_TOOLS]) {
      expect(s).not.toMatch(/codex/i);
      expect(s).toContain("puts it all back when you stop");
    }
  });
});
