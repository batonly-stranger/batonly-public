// The relay connection's source uses nothing the page's content policy (N7)
// forbids, writes nothing to the page, and keeps nothing anywhere: no HTML
// sinks, no eval, no storage, no cookie, no other network call, no log.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";

const dir = new URL("../", import.meta.url);
const FORBIDDEN = [
  /innerHTML/, /outerHTML/, /insertAdjacentHTML/, /document\.write/, /\beval\s*\(/, /new\s+Function\b/,
  /setTimeout\s*\(\s*["'`]/, /localStorage/, /sessionStorage/, /indexedDB/, /document\.cookie/, /\bfetch\s*\(/,
  /XMLHttpRequest/, /sendBeacon/, /EventSource/, /\bWorker\s*\(/, /importScripts/, /serviceWorker/,
  /console\./, /\bimport\s*\(/,
];

test("the relay connection's source holds nothing the page's policy forbids", async () => {
  const files = (await readdir(dir)).filter((f) => f.endsWith(".mjs"));
  assert.ok(files.length >= 5, files.join(", "));
  for (const f of files) {
    const text = await readFile(new URL(f, dir), "utf8");
    for (const re of FORBIDDEN) assert.doesNotMatch(text, re, `${f}: ${re}`);
  }
});
