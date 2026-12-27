// C89 (#1777; Tess, Mac, 17 Dec, 1917-deny-words-m36.png): the red boxes at the top of the main window have the
// banners' inner margin; the text did not start flush at the left edge.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

describe("the red boxes at the top of the main window", () => {
  it("sit in a slot with the banners' inner margin, both of them", () => {
    const src = readFileSync(join(process.cwd(), "src", "App.svelte"), "utf8");
    const boxes = src.match(/<FailureBox\b/g) ?? [];
    const slotted = src.match(/<div class="failure-slot"><FailureBox\b/g) ?? [];
    expect(slotted.length).toBe(boxes.length);
    expect(boxes.length).toBe(2);
    expect(src).toMatch(/\.failure-slot\s*\{\s*padding:\s*8px 16px;/);
    expect(src).toMatch(/\.error-banner\s*\{[^}]*padding:\s*8px 16px;/);
  });
});
