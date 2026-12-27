// Runs checks.js in the browser; run.mjs reads window.__results.
import { run } from "./checks.js";

const files = {
  test: "./batonly_core_test.wasm",
  ship: "../../src/lib/core/batonly_core.wasm",
  expect: "../tests/refusals.expect.json",
};
const load = async (name) => {
  const r = await fetch(files[name]);
  if (!r.ok) throw new Error(`${files[name]}: ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
};
const status = document.getElementById("status");
run(load).then(
  (results) => {
    window.__results = results;
    const failed = results.filter((r) => !r.ok).length;
    status.textContent = `${results.length - failed} of ${results.length} checks pass`;
  },
  (e) => {
    window.__results = [{ name: `the checks stopped: ${e && e.message}`, ok: false }];
    status.textContent = "the checks stopped";
  },
);
