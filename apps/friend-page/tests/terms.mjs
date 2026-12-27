// The three terms pages (C75, #1645: /terms, /beta-terms, /privacy) in real browsers, from the build. For each build
// in dist/, each browser and each page, on a 320 px screen that asks for dark colours:
//
//   - the page answers 200 with the page's content policy, and shows its text's own heading as its title and <h1>;
//   - its links go only to the other two pages, on the same address;
//   - it has no script, makes no request outside its own origin, gets no content-policy report and sets no cookie;
//   - it is light only: black words on white, though the screen asks for dark;
//   - it reads on a phone: nothing is wider than the screen (no sideways scroll), and the text is at least 16 px.
//
//   pnpm build && pnpm test:terms
//
// FRIEND_PAGE_BROWSERS (default chromium,firefox,webkit) and FRIEND_PAGE_TARGETS (default test,production) pick
// what runs; a browser that is not installed is a failure, not a skip. Firefox gets its own data folders, as in
// tests/browser.mjs. Tests only: nothing of Playwright ships.

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, firefox, webkit } from "playwright";
import { loadPages } from "../scripts/terms.mjs";
import { serveDist } from "./serve.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const ENGINES = { chromium, firefox, webkit };
const browsers = (process.env.FRIEND_PAGE_BROWSERS ?? "chromium,firefox,webkit").split(",").map((s) => s.trim()).filter(Boolean);
const targets = (process.env.FRIEND_PAGE_TARGETS ?? "test,production").split(",").map((s) => s.trim()).filter(Boolean);
const { pages } = loadPages();

const work = await mkdtemp(join(tmpdir(), "batonly-friend-page-terms-test-"));
const launchOptions = {
  chromium: {},
  firefox: { env: { ...process.env, MOZ_APP_DATA: join(work, "app-data"), MOZ_LOCAL_APP_DATA: join(work, "local-app-data") } },
  webkit: {},
};

let failed = 0;
/** @param {boolean} ok @param {string} what */
function expect(ok, what) {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed++;
}

try {
  for (const name of targets) {
    const server = await serveDist(join(root, "dist", name));
    try {
      for (const b of browsers) {
        const engine = ENGINES[/** @type {keyof typeof ENGINES} */ (b)];
        if (!engine) throw new Error(`unknown browser ${b}`);
        const base = `${name}/${b}`;
        const browser = await engine.launch(launchOptions[/** @type {keyof typeof launchOptions} */ (b)]);
        try {
          for (const [path, { title }] of Object.entries(pages)) {
          const context = await browser.newContext({
            ignoreHTTPSErrors: true,
            viewport: { width: 320, height: 640 },
            colorScheme: "dark",
          });
          const page = await context.newPage();
          /** @type {string[]} */
          const requests = [];
          /** @type {string[]} */
          const errors = [];
          page.on("request", (r) => requests.push(r.url()));
          page.on("pageerror", (e) => errors.push(String(e)));
          await page.addInitScript(() => {
            /** @type {any} */ (window).__violations = [];
            document.addEventListener("securitypolicyviolation", (e) => {
              /** @type {any} */ (window).__violations.push(`${e.effectiveDirective} ${e.blockedURI}`);
            });
          });

          const label = `${base} /${path}`;
          const res = await page.goto(`${server.origin}/${path}`, { waitUntil: "load" });
          expect(res?.status() === 200, `${label}: answers 200`);
          expect((res?.headers()["content-security-policy"] ?? "").includes("default-src 'none'"), `${label}: carries the page's content policy`);
          expect((await page.title()) === title, `${label}: the title is the terms' heading`);
          expect((await page.locator("h1").textContent()) === title, `${label}: the <h1> is the terms' heading`);

          const seen = await page.evaluate(() => {
            const px = (/** @type {string} */ v) => Number.parseFloat(v);
            const html = getComputedStyle(document.documentElement);
            const body = getComputedStyle(document.body);
            const smallest = Math.min(
              ...[...document.querySelectorAll("main p, main li")].map((e) => px(getComputedStyle(e).fontSize)),
            );
            return {
              scripts: document.scripts.length,
              scheme: html.colorScheme,
              color: body.color,
              background: html.backgroundColor,
              bodyBackground: body.backgroundColor,
              wide: document.documentElement.scrollWidth,
              screen: window.innerWidth,
              smallest,
              violations: /** @type {any} */ (window).__violations.slice(),
              cookie: document.cookie,
              links: [...document.querySelectorAll("a")].map((a) => a.getAttribute("href")),
            };
          });
          const others = Object.keys(pages).filter((p) => p !== path).map((p) => `/${p}`);
          expect(seen.links.every((h) => others.includes(h ?? "")), `${label}: links only to the other terms pages (${seen.links.join(", ")})`);
          expect(seen.scripts === 0, `${label}: has no script`);
          const other = requests.filter((u) => new URL(u).origin !== server.origin);
          expect(other.length === 0, `${label}: every request to the page's own origin${other.length ? `; others: ${other.join(", ")}` : ""}`);
          expect(seen.violations.length === 0, `${label}: no content-policy report${seen.violations.length ? `: ${seen.violations.join("; ")}` : ""}`);
          expect(errors.length === 0, `${label}: no script error${errors.length ? `: ${errors.join("; ")}` : ""}`);
          expect(seen.cookie === "" && (await context.cookies()).length === 0, `${label}: no cookie`);
          expect(seen.scheme === "light", `${label}: light only (color-scheme ${seen.scheme})`);
          expect(
            seen.color === "rgb(0, 0, 0)" && seen.background === "rgb(255, 255, 255)" && seen.bodyBackground === "rgb(255, 255, 255)",
            `${label}: black on white though the screen asks for dark (${seen.color} on ${seen.background}, body ${seen.bodyBackground})`,
          );
          expect(seen.wide <= seen.screen, `${label}: no sideways scroll at 320 px (${seen.wide} <= ${seen.screen})`);
          expect(seen.smallest >= 16, `${label}: the text is at least 16 px (${seen.smallest})`);
          await context.close();
          }
        } finally {
          await browser.close();
        }
      }
    } finally {
      await server.close();
    }
  }
} finally {
  await rm(work, { recursive: true, force: true });
}

if (failed) {
  console.error(`${failed} check(s) failed`);
  process.exit(1);
}
console.log("ok: the three terms pages are light, script-free, and read on a 320 px screen, in every browser tried");
