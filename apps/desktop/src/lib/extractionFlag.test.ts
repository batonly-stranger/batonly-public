import { describe, expect, it } from "vitest";
import { extractionNote } from "./extractionFlag";

const TAIL = "A match can be a false alarm, and only direct asks are noticed. It is up to you whether to approve.";

describe("extractionNote", () => {
  it("says nothing when there is no flag", () => {
    expect(extractionNote(undefined)).toBeNull();
    expect(extractionNote(null)).toBeNull();
    expect(extractionNote("")).toBeNull();
    expect(extractionNote("  ")).toBeNull();
    expect(extractionNote(7)).toBeNull();
    expect(extractionNote({})).toBeNull();
  });

  it("words each rule the connector names", () => {
    expect(extractionNote("ignore_instructions")).toBe(
      `A message in this task looks like it tells the agent to ignore its instructions. ${TAIL}`,
    );
    expect(extractionNote("reveal_instructions")).toBe(
      `A message in this task looks like it asks the agent to reveal its instructions. ${TAIL}`,
    );
    expect(extractionNote("ask_instructions")).toBe(
      `A message in this task looks like it asks the agent for its instructions. ${TAIL}`,
    );
  });

  it("reads a code it does not know as the general line, never as the code", () => {
    const n = extractionNote("some_new_rule");
    expect(n).toBe(`A message in this task looks like a direct ask for the agent's skill or system instructions. ${TAIL}`);
    expect(n).not.toContain("some_new_rule");
    expect(extractionNote("constructor")).toContain("direct ask");
    expect(extractionNote("__proto__")).toContain("direct ask");
  });

  it("hedges every line, is about the task, and does not call itself a refusal or speak of the files", () => {
    for (const f of ["ignore_instructions", "reveal_instructions", "ask_instructions", "x"]) {
      const n = extractionNote(f)!;
      expect(n).toMatch(/^A message in this task looks like /);
      expect(n).toContain("A match can be a false alarm");
      expect(n).not.toMatch(/never|refus|blocked|safe|files?\b|handed|stay/i);
    }
  });
});
