// The three pages of terms/ (C75, #1645): the friend's terms, the Beta Terms
// and the Privacy notice, checked on their own, with Node only.
//
//   node scripts/check-terms.mjs            every page can be shown (strict
//                                           subset, every slot known); prints
//                                           whether they may be released
//   node scripts/check-terms.mjs --release  fails unless they may be released:
//                                           release.json marked approved by a
//                                           named person, no open point, and no
//                                           [A1]-style marker or placeholder
//                                           left in any text
//
// The release workflow (.github/workflows/friend-terms-release.yml) runs the
// second form; a production build (scripts/build.mjs) refuses to start on
// the same problems.

import { fileURLToPath } from "node:url";
import { loadPages } from "./terms.mjs";

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args.some((a) => a !== "--release")) {
    console.error("usage: node scripts/check-terms.mjs [--release]");
    process.exit(2);
  }
  const release = args.includes("--release");
  let problems;
  try {
    ({ problems } = loadPages());
  } catch (e) {
    console.error(`error: a page cannot be shown: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
  if (problems.length === 0) {
    console.log("ok: the pages are approved and hold no open point or placeholder");
  } else if (release) {
    for (const p of problems) console.error(`error: ${p}`);
    console.error("error: the pages of apps/friend-page/terms/ may not be released (release.json)");
    process.exit(1);
  } else {
    console.log(`ok: the pages can be shown; not releasable yet (${problems.length} problems; --release lists them)`);
  }
}
