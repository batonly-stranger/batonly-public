// Spike #1402: run the page's checks in Node (same WebCrypto), as a quick
// local test before the browsers. Usage: node page/node-check.mjs
import { readFile } from "node:fs/promises";
import { loadCore, runChecks } from "./c1.js";

const wasm = await readFile(new URL("../wasm/target/wasm32-unknown-unknown/release/batonly_c1_wasm.wasm", import.meta.url));
const call = await loadCore(wasm);
let failed = 0;
await runChecks(call, (name, ok, detail = "") => {
  if (!ok) failed++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
});
console.log(`node ${process.version}: ${failed} failed`);
process.exit(failed ? 1 : 0);
