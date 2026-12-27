// The go-live gates of the friend's page (C42, #1443): deploy/go-live.json.
//
//   node deploy/go-live.mjs [-]
//     With `-`, reads the gates from stdin (the release workflow passes an
//     earlier commit's file, to roll back only to a released commit). Exits 0 only when every gate is done, with its evidence; else lists
//     what is left and exits 1. The release workflow
//     (.github/workflows/friend-page-release.yml) runs it before it builds.
//
// The list itself is checked too: it must hold every gate C42 names
// (REQUIRED), so removing one is a change a reviewer sees in this file.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** The gates C42's acceptance names; the file may add more, never fewer. */
export const REQUIRED = Object.freeze(["mail-security", "mail-privacy", "mail-hello", "mail-abuse", "sealed-card"]);

/** @typedef {{ id: string, what: string, done: boolean, evidence: string }} Gate */

/** @param {unknown} data the parsed go-live.json */
export function goLiveProblems(data) {
  /** @type {string[]} */
  const problems = [];
  const gates = /** @type {{ gates?: unknown }} */ (data)?.gates;
  if (!Array.isArray(gates)) return ["go-live.json has no list of gates"];
  const ids = new Set();
  for (const g of /** @type {Partial<Gate>[]} */ (gates)) {
    if (typeof g?.id !== "string" || typeof g.what !== "string" || typeof g.done !== "boolean" || typeof g.evidence !== "string") {
      problems.push(`a gate is not {id, what, done, evidence}: ${JSON.stringify(g)}`);
      continue;
    }
    if (ids.has(g.id)) problems.push(`gate ${g.id} is listed twice`);
    ids.add(g.id);
    if (!g.done) problems.push(`not done: ${g.id}: ${g.what}`);
    else if (g.evidence.trim() === "") problems.push(`done without evidence: ${g.id}`);
  }
  for (const id of REQUIRED) {
    if (!ids.has(id)) problems.push(`gate ${id} is missing from go-live.json`);
  }
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const file = process.argv[2] === "-" ? 0 : fileURLToPath(new URL("./go-live.json", import.meta.url));
  const problems = goLiveProblems(JSON.parse(readFileSync(file, "utf8")));
  if (problems.length) {
    for (const p of problems) console.error(`error: ${p}`);
    console.error("the friend's page is not released while a go-live gate is open (docs/dev/friend-page-release.md)");
    process.exit(1);
  }
  console.log("ok: every go-live gate is done, with its evidence");
}
