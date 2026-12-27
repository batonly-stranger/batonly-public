import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { REQUIRED, goLiveProblems } from "./go-live.mjs";

const FILE = JSON.parse(readFileSync(new URL("./go-live.json", import.meta.url), "utf8"));
const done = (id: string) => ({ id, what: id, done: true, evidence: "seen" });

describe("the go-live gates (C42)", () => {
  it("lists every gate C42 names, in the file as committed", () => {
    expect(FILE.gates.map((g: { id: string }) => g.id)).toEqual(REQUIRED);
  });

  it("refuses the release for each gate of the file that is not done", () => {
    const open = FILE.gates.filter((g: { done: boolean }) => !g.done).map((g: { id: string; what: string }) => `not done: ${g.id}: ${g.what}`);
    expect(goLiveProblems(FILE)).toEqual(open);
  });

  it("passes only when every gate is done with its evidence", () => {
    expect(goLiveProblems({ gates: REQUIRED.map(done) })).toEqual([]);
    const noEvidence = REQUIRED.map(done);
    noEvidence[0] = { ...noEvidence[0]!, evidence: " " };
    expect(goLiveProblems({ gates: noEvidence })).toEqual(["done without evidence: mail-security"]);
  });

  it("refuses a list with a gate left out, listed twice, or of the wrong shape", () => {
    expect(goLiveProblems({ gates: REQUIRED.slice(1).map(done) })).toEqual(["gate mail-security is missing from go-live.json"]);
    expect(goLiveProblems({ gates: [...REQUIRED.map(done), done("mail-hello")] })).toEqual(["gate mail-hello is listed twice"]);
    expect(goLiveProblems({ gates: [...REQUIRED.map(done), { id: "x", done: "yes" }] }).join("\n")).toMatch(/not \{id, what, done, evidence\}/);
    expect(goLiveProblems({})).toEqual(["go-live.json has no list of gates"]);
  });
});
