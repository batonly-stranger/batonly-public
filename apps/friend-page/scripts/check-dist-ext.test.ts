import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { checkDist } from "./check-dist.mjs";
import { cloudflareHeadersFile } from "../deploy/headers.mjs";

// C67: the joined page names the two A2A extension identifiers in its
// messages. They are never fetched, so the address check lets exactly them by.
let dir = "";
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "friend-page-dist-ext-"));
  mkdirSync(join(dir, "assets"));
  writeFileSync(
    join(dir, "index.html"),
    '<!doctype html><html><head><script type="module" crossorigin src="/assets/index-a.js"></script></head><body><div id="app"></div></body></html>',
  );
  for (const page of ["terms", "beta-terms", "privacy"]) {
    writeFileSync(join(dir, `${page}.html`), "<!doctype html><main><h1>T</h1></main>");
  }
  writeFileSync(join(dir, "_headers"), cloudflareHeadersFile("test"));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const problemsWith = (js: string) => {
  writeFileSync(join(dir, "assets", "index-a.js"), js);
  return (checkDist("test", dir) as string[]).join("\n");
};

describe("the extension identifiers in the built page", () => {
  it("allows exactly the task and compute extension identifiers", () => {
    expect(problemsWith('const a="https://batonly.ai/ext/task/v1",b="https://batonly.ai/ext/compute/v1"')).not.toMatch(/another address/);
  });

  it("still fails on any other batonly.ai address", () => {
    for (const url of ["https://batonly.ai/ext/task/v2", "https://batonly.ai/ext/other/v1", "https://batonly.ai/ext/task/v1/x", "https://batonly.ai/"]) {
      expect(problemsWith(`const a="${url}"`)).toMatch(/names another address/);
    }
  });
});
