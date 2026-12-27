// C58: the guide's command and example blocks stay readable (WCAG AA, 4.5:1) in both themes. Tess saw light text on a
// light chip on Linux: the global `code` chip (app.css) painted over the block's own dark background. The colours now
// come only from the app's tokens, and the block resets the chip. A unit test over the token pairs: no browser needed.

import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

// Read from disk: the build turns a `?raw` css import into nothing here.
const appCss = readFileSync(join(process.cwd(), "src/app.css"), "utf8");
const guide = readFileSync(join(process.cwd(), "src/components/TerminalGuide.svelte"), "utf8");

function tokens(block: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of block.matchAll(/--([a-z-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)) out[m[1] as string] = m[2] as string;
  return out;
}
const light = tokens(appCss.slice(0, appCss.indexOf("@media (prefers-color-scheme: dark)")));
const dark = { ...light, ...tokens(appCss.slice(appCss.indexOf("@media (prefers-color-scheme: dark)"))) };

function lum(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * (c[0] as number) + 0.7152 * (c[1] as number) + 0.0722 * (c[2] as number);
}
export function contrast(a: string, b: string): number {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

/** The declarations of the first rule whose selector is exactly `selector` in the guide's style block. */
function rule(selector: string): Record<string, string> {
  const style = guide.slice(guide.indexOf("<style>"));
  const m = style.match(new RegExp(`(?:^|\\n)\\s*${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{([^}]*)\\}`));
  expect(m, `rule ${selector}`).not.toBeNull();
  const out: Record<string, string> = {};
  for (const d of (m?.[1] ?? "").split(";")) {
    const i = d.indexOf(":");
    if (i > 0) out[d.slice(0, i).trim()] = d.slice(i + 1).trim();
  }
  return out;
}
const resolve = (v: string | undefined, theme: Record<string, string>): string => {
  const name = /^var\(--([a-z-]+)\)$/.exec(v ?? "")?.[1];
  expect(name, `a token, not a fixed colour: ${v}`).toBeDefined();
  return theme[name as string] as string;
};

describe("the guide's blocks are readable in both themes", () => {
  it("the contrast helper is right", () => {
    expect(contrast("#000000", "#ffffff")).toBeCloseTo(21, 0);
    expect(contrast("#f2f2f2", "#eeeef5")).toBeLessThan(1.2); // Tess's clash: light on light
  });
  for (const [name, theme] of [["light", light], ["dark", dark]] as const) {
    for (const sel of [".command", ".example"]) {
      it(`${sel} text on its background is at least 4.5:1 (${name})`, () => {
        const pre = rule("pre");
        const r = rule(sel);
        const text = resolve(pre.color, theme);
        const bg = resolve(r.background, theme);
        expect(contrast(text, bg)).toBeGreaterThanOrEqual(4.5);
      });
    }
  }
  it("the code inside a block takes the block's colours, never the global chip", () => {
    const code = rule("pre code");
    expect(code.background).toBe("transparent");
    expect(code.color).toBe("inherit");
    expect(guide).not.toMatch(/#[0-9a-fA-F]{3,6}\b/); // no fixed colour left in the component
  });
  it("inline code elsewhere (text or muted text on the chip) is readable in both themes", () => {
    for (const theme of [light, dark]) {
      expect(contrast(theme.text as string, theme.chip as string)).toBeGreaterThanOrEqual(4.5);
      expect(contrast(theme.muted as string, theme.chip as string)).toBeGreaterThanOrEqual(4.5);
    }
  });
  it("the global code chip is what the block resets", () => {
    expect(appCss).toMatch(/\ncode\s*\{[^}]*background:\s*var\(--chip\)/);
  });
});
