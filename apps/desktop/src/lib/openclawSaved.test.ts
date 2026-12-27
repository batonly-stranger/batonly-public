import { describe, expect, it } from "vitest";
import type { ConnectorState, SavedOpenclawState } from "./api";
import { openclawLine } from "./openclawSaved";

const stopped = { state: "installed_stopped" } as unknown as ConnectorState;
const running = { state: "running" } as unknown as ConnectorState;
const s = (problem: string | null, refused: boolean): SavedOpenclawState => ({ openclaw: true, problem, refused });

describe("the OpenClaw line (#1351)", () => {
  it("says nothing when all is well, before an answer, or for another setup", () => {
    expect(openclawLine(null, stopped)).toBeNull();
    expect(openclawLine(s(null, false), stopped)).toBeNull();
    expect(openclawLine({ openclaw: false, problem: "program_missing", refused: true }, stopped)).toBeNull();
  });
  it("says what a start does, never why sharing stopped", () => {
    for (const p of ["program_missing", "node_missing", "anyone_can_change", "other_account", "cannot_tell"]) {
      const off = openclawLine(s(p, true), stopped)!;
      expect(off.refused).toBe(true);
      expect(off.text.startsWith("Batonly won't start sharing: ")).toBe(true);
      const on = openclawLine(s(p, true), running)!;
      expect(on.text.endsWith("so Batonly won't start sharing with it again.")).toBe(true);
      for (const t of [off.text, on.text]) {
        expect(t).not.toMatch(/stopped|`|\/|PATH|connector|service|Set up sharing again/);
      }
    }
  });
  it("says 'may not' for a check that ran out of time", () => {
    expect(openclawLine(s("check_unfinished", true), stopped)!.text.startsWith("Batonly may not start sharing")).toBe(true);
    expect(openclawLine(s("check_unfinished", true), running)!.text).toContain("it may not start sharing with it again");
  });
  it("names another account plainly", () => {
    expect(openclawLine(s("other_account", true), stopped)!.text).toContain("belongs to another account on this computer");
  });
  it("warns, without refusing, while grey findings are warnings", () => {
    for (const p of ["group_can_change", "cannot_tell", "check_unfinished"]) {
      const w = openclawLine(s(p, false), running)!;
      expect(w.refused).toBe(false);
      expect(w.text).toContain("From a later version");
    }
  });
});
