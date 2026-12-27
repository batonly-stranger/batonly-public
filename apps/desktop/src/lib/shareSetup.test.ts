import { describe, expect, it } from "vitest";
import { canShare, problemWords, verdictHint, verdictWords, type OpenclawProblem, type ShareVerdict } from "./shareSetup";

// #1342: a Hermes that someone else can change is not run, and the screen says why and what to do, in plain
// words: no command, no file, no "connector" or "service".
describe("verdicts of the trust check", () => {
  const refused: ShareVerdict[] = ["not_allowed_anyone", "not_allowed_other_account", "not_allowed_cannot_tell"];

  it("names who can change it, and is never shareable", () => {
    expect(verdictWords("not_allowed_anyone")).toContain("anyone using this computer can change it");
    expect(verdictWords("not_allowed_other_account")).toContain("another account on this computer can change it");
    expect(verdictWords("not_allowed_cannot_tell")).toContain("can't tell who else can change it");
    expect(verdictWords("not_checked")).toBe("Not checked yet.");
    for (const v of [...refused, "not_checked" as const]) {
      expect(canShare({ runtime: "hermes", version: null, verdict: v })).toBe(false);
    }
  });

  it("says what to do, in plain words", () => {
    for (const v of refused) {
      const hint = verdictHint({ runtime: "hermes", verdict: v }) ?? "";
      expect(hint).toBe("Install Hermes in a folder that only you can change, inside your own user folder, then choose Look again.");
    }
    expect(verdictHint({ runtime: "hermes", verdict: "not_checked" })).toBe("Choose Look again.");
    for (const v of [...refused, "not_checked" as const]) {
      const text = `${verdictWords(v)} ${verdictHint({ runtime: "hermes", verdict: v }) ?? ""}`;
      expect(text).not.toMatch(/connector|service|\.toml|hermes_bin|terminal|command/i);
    }
  });
});

describe("an OpenClaw found on a Mac that can't be used (#1351)", () => {
  const problems: OpenclawProblem[] = ["program_not_found", "node_not_found"];
  it("is never offered, and says why in plain words, with no command", () => {
    for (const problem of problems) {
      expect(canShare({ runtime: "openclaw", version: "2026.11.3", verdict: "reviewed", problem })).toBe(false);
      const w = problemWords({ problem })!;
      const text = `${w.line} ${w.hint}`;
      expect(text).not.toMatch(/`|\$|npm|brew|sudo|PATH|connector|service/i);
      expect(text).toMatch(/Look again/);
    }
    expect(problemWords({})).toBeNull();
  });
  it("says what was not found in the usual places, not that it isn't there", () => {
    expect(problemWords({ problem: "node_not_found" })!.line).toContain("could not find Node.js");
    expect(problemWords({ problem: "node_not_found" })!.line).toContain("in the usual places");
    expect(problemWords({ problem: "program_not_found" })!.line).toContain("in the usual places");
  });
  it("never points to a way that gives an OpenClaw version Batonly doesn't share", () => {
    for (const problem of problems) {
      const w = problemWords({ problem })!;
      expect(`${w.line} ${w.hint}`).not.toMatch(/installer|OpenClaw app|install it again|latest|newest/i);
    }
    expect(problemWords({ problem: "program_not_found" })!.hint).toContain("the OpenClaw version named in the beta notes");
  });
});

describe("an OpenClaw gateway that is only starting (#1496)", () => {
  it("is never labelled Needs fixing, and says why with check again", async () => {
    const { lineStatusWords, checkResultWords, failReasons } = await import("./shareSetup");
    const starting = { status: "fail" as const, code: "openclaw_gateway_not_answering", params: {} };
    const ok = { status: "pass" as const, code: "", params: {} };
    expect(lineStatusWords(starting)).toBe("Not answering yet");
    expect(checkResultWords([ok, starting])).toBe("OpenClaw may still be starting. Check again in a moment.");
    expect(failReasons([ok, starting])[0]).toContain("it may still be starting");
    // Another failure next to it: that one needs fixing.
    const other = { status: "fail" as const, code: "", params: {} };
    expect(checkResultWords([starting, other])).toBe("Something needs fixing before sharing can start.");
    expect(lineStatusWords(other)).toBe("Needs fixing");
    expect(checkResultWords([ok])).toBe("Everything is ready.");
  });
});
