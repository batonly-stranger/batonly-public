// The built page in real browsers, with a network log (design note part one,
// N7: "the page loads nothing from any other origin (C29: a test with a
// network log)"). For each build in dist/ and each browser:
//
//   - every request the page makes goes to its own origin;
//   - nothing breaks the content policy, and no script error is thrown;
//   - the page draws its first screen, so Svelte's one Trusted Types policy
//     works under require-trusted-types-for;
//   - no cookie exists and no service worker is registered;
//   - the policy is in force: a fetch to another origin is refused and
//     reported, raw HTML is refused, and a second Trusted Types policy
//     cannot be made (where the browser has Trusted Types).
//
//   pnpm build && pnpm test:browser
//
// FRIEND_PAGE_BROWSERS (default chromium,firefox,webkit) picks the browsers;
// one that is not installed is a failure, not a skip. Tests only: nothing of
// Playwright ships.
//
// Firefox gets its own per-user data folders (MOZ_APP_DATA,
// MOZ_LOCAL_APP_DATA) in a fresh folder under the temp folder, removed at the
// end (also when a check throws): without them it uses the user's ~/Library folders, and when it cannot
// use those (the CI Mac's runner user) it stops with "Could not find profile
// folder" before any check runs (the same fix as the core's browser test, C30). Run on macOS only; Windows
// is not run (the friend page job is macOS).

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, firefox, webkit } from "playwright";
import { serveDist } from "./serve.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const ENGINES = { chromium, firefox, webkit };
const browsers = (process.env.FRIEND_PAGE_BROWSERS ?? "chromium,firefox,webkit").split(",").map((s) => s.trim()).filter(Boolean);
const targets = (process.env.FRIEND_PAGE_TARGETS ?? "test,production").split(",").map((s) => s.trim()).filter(Boolean);

const work = await mkdtemp(join(tmpdir(), "batonly-friend-page-browser-test-"));
/** Launch options per browser: only Firefox needs its own data folders. */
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
    const dist = join(root, "dist", name);
    const server = await serveDist(dist);
    try {
      for (const b of browsers) {
        const engine = ENGINES[/** @type {keyof typeof ENGINES} */ (b)];
        if (!engine) throw new Error(`unknown browser ${b}`);
        const label = `${name}/${b}`;
        const browser = await engine.launch(launchOptions[/** @type {keyof typeof launchOptions} */ (b)]);
        try {
          // The test server's certificate is self-signed.
          const context = await browser.newContext({ ignoreHTTPSErrors: true });
          const page = await context.newPage();
          /** @type {string[]} */
          const requests = [];
          /** @type {string[]} */
          const errors = [];
          page.on("request", (r) => requests.push(r.url()));
          page.on("pageerror", (e) => errors.push(String(e)));
          // Records content-policy reports in the page (the test's own script,
          // added by the browser tool, not by the page).
          await page.addInitScript(() => {
            /** @type {any} */ (window).__violations = [];
            document.addEventListener("securitypolicyviolation", (e) => {
              /** @type {any} */ (window).__violations.push(`${e.effectiveDirective} ${e.blockedURI}`);
            });
          });

          const res = await page.goto(`${server.origin}/`, { waitUntil: "load" });
          expect(res?.status() === 200, `${label}: the page answers 200`);
          expect((res?.headers()["content-security-policy"] ?? "").includes("default-src 'none'"), `${label}: the page carries its content policy`);
          // Opened without a link: Svelte draws Dee's no-link title (C39) under Trusted Types.
          const heading = await page.locator("main h1").textContent({ timeout: 5000 }).catch(() => null);
          expect(heading === "Open your friend's link", `${label}: the first screen is drawn (Svelte under Trusted Types): ${heading}`);

          const own = requests.filter((u) => new URL(u).origin === server.origin);
          const other = requests.filter((u) => new URL(u).origin !== server.origin);
          expect(own.length >= 3 && other.length === 0, `${label}: ${own.length} requests, all to the page's own origin${other.length ? `; others: ${other.join(", ")}` : ""}`);
          const violations = await page.evaluate(() => /** @type {any} */ (window).__violations.slice());
          expect(violations.length === 0, `${label}: no content-policy report${violations.length ? `: ${violations.join("; ")}` : ""}`);
          expect(errors.length === 0, `${label}: no script error${errors.length ? `: ${errors.join("; ")}` : ""}`);

          const cookies = await context.cookies();
          const docCookie = await page.evaluate(() => document.cookie);
          expect(cookies.length === 0 && docCookie === "", `${label}: no cookie`);
          const workers = await page.evaluate(async () =>
            "serviceWorker" in navigator ? (await navigator.serviceWorker.getRegistrations()).length : 0,
          );
          expect(workers === 0, `${label}: no service worker`);

          // The policy is really in force (so the checks above can fail).
          const outside = await page.evaluate(async () => {
            try {
              await fetch("https://127.0.0.2:9/");
              return "fetched";
            } catch {
              return "refused";
            }
          });
          await page.waitForTimeout(200);
          const after = await page.evaluate(() => /** @type {any} */ (window).__violations.slice());
          expect(outside === "refused" && after.some((v) => v.startsWith("connect-src")), `${label}: a fetch to another origin is refused and reported`);
          expect(!requests.some((u) => u.startsWith("https://127.0.0.2")), `${label}: the refused fetch never left the browser`);

          const tt = await page.evaluate(() => {
            if (!("trustedTypes" in window)) return { has: false, html: "", policy: "" };
            let html = "written";
            try {
              document.createElement("div").innerHTML = "<b>x</b>";
            } catch {
              html = "refused";
            }
            let policy = "made";
            try {
              /** @type {any} */ (window).trustedTypes.createPolicy("another", { createHTML: (/** @type {string} */ s) => s });
            } catch {
              policy = "refused";
            }
            return { has: true, html, policy };
          });
          if (b === "chromium") expect(tt.has, `${label}: the browser has Trusted Types`);
          if (tt.has) {
            expect(tt.html === "refused", `${label}: raw HTML is refused`);
            expect(tt.policy === "refused", `${label}: no second Trusted Types policy can be made`);
          } else {
            console.log(`note ${label}: this browser has no Trusted Types; the rest of the policy still applies`);
          }
          await context.close();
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
console.log("ok: the page loads only its own files, in every browser tried");
