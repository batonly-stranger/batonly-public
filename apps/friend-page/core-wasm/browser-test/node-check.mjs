// The browser checks (checks.js, key-checks.js) in Node, for a quick local run:
//   ../build.sh && ../build.sh test && node node-check.mjs
// Node has no IndexedDB: the key checks use a store in memory (memory-store.mjs); the browsers use the real one.
import { readFile } from "node:fs/promises";
import { run } from "./checks.js";
import * as key from "./key-checks.js";
import { memoryBrowser } from "./memory-store.mjs";

const here = new URL(".", import.meta.url);
const files = {
  test: new URL("batonly_core_test.wasm", here),
  ship: new URL("../../src/lib/core/batonly_core.wasm", here),
  expect: new URL("../tests/refusals.expect.json", here),
};
const load = (name) => readFile(files[name]);
const results = await run(load);

const check = (name, ok, note) => results.push(note ? { name: `key: ${name}`, ok: !!ok, note } : { name: `key: ${name}`, ok: !!ok });
const step = async (name, f) => {
  try {
    await f();
  } catch (e) {
    check(`${name} stopped: ${e && e.message}`, false);
  }
};
const scratch = new Map();
const mem = memoryBrowser();
const env = { load, ...mem, scratch: { get: (k) => scratch.get(k), set: (k, v) => scratch.set(k, v) } };
await step("make", () => key.stepMake(env, check));
await step("reload", () => key.stepReload(env, check));
await step("race", async () => {
  const got = await Promise.all([key.stepRace(env, check, "a"), key.stepRace(env, check, "b")]);
  check("race: exactly one tab opened it", got.filter((g) => g === "ok").length === 1, got.join());
});
await step("forget", async () => {
  const watcher = await key.stepWatch(env);
  await key.stepForget(env, check);
  await watcher.gone;
  check("forget: the other tab was told", watcher.friendKey.forgotten);
});
await step("after", () => key.stepAfter(env, check));
// Again, with a push that fails at once.
scratch.clear();
await step("make again", () => key.stepMake(env, () => {}));
await step("forget, push fails", () => key.stepForgetFailing(env, check));
// A reload with the "forget pending" mark set (the browsers also close a tab during the tell).
scratch.clear();
await step("make, then the mark", async () => {
  await key.stepMake(env, () => {});
  await key.stepMark(env, check);
});
await step("start with the mark", () => key.stepStart(env, check, "mark"));

// SHOW=1 lists every key check.
if (process.env.SHOW) for (const r of results.filter((r) => r.name.startsWith("key:"))) console.log(r.ok ? "ok  " : "BAD ", r.name, r.note ?? "");
const failed = results.filter((r) => !r.ok);
for (const r of failed) console.log(`FAIL ${r.name}${r.note ? ` (${r.note})` : ""}`);
console.log(`node ${process.version}: ${results.length - failed.length} of ${results.length} checks pass`);
process.exit(failed.length ? 1 : 0);
