// Run the protocol core's checks (checks.js) in real browsers: Chromium,
// Firefox and WebKit (Safari's engine), headless, through Playwright (#1431).
// Then the friend's key (key-checks.js, C32 #1433), one page load per step in
// one browser context: made, kept after a reload with its export still
// refused, rotated, two tabs opening one envelope, "Forget this browser"
// with another tab open, a Forget whose tab is closed during the tell, and a
// reload with the "forget pending" mark set. CI only; nothing here ships.
//
//   ../build.sh && ../build.sh test
//   pnpm install --frozen-lockfile && pnpm exec playwright install chromium firefox webkit
//   node run.mjs                # all three
//   BROWSERS=firefox node run.mjs
//
// In CI, Chromium and Firefox run on the Macs (BROWSERS=chromium,firefox) and
// WebKit on Linux (BROWSERS=webkit, WebKitGTK, not Safari): on the Macs' runner
// users WebKit cannot store a non-extractable CryptoKey in IndexedDB.
//
// The page is served from 127.0.0.1 with the friend's page's content policy
// (design note N7), except that connect-src is 'self' here, so the test page
// can fetch the wasm and the expected codes. So the core is shown to load
// under script-src 'self' 'wasm-unsafe-eval' and Trusted Types, with no
// 'unsafe-eval'. Exits 1 if any check fails in any browser.
//
// Firefox gets its own per-user data folders (MOZ_APP_DATA,
// MOZ_LOCAL_APP_DATA) in a fresh folder under the temp folder: without them
// it uses the user's ~/Library folders, and when it cannot use those (the CI
// Mac's runner user, first run of #1567) it stops with "Could not find
// profile folder" before any check runs.
//
// Diagnostics (#1585, the WebKit run on the CI Mac where the watching tab was never told of the Forget): every key
// step and every page crash or close is logged with its time since the browser started, the forget step's results
// are printed as soon as it returns, and if the watching tab is not told in time its state is printed (still open,
// told or not, visibility, whether the database is still there) before the run fails as before.
//
// With TRACE_DIR set (CI), each browser's run is recorded as a Playwright trace, kept only when that browser failed
// (TRACE_DIR/<browser>.zip; CI uploads it): the pages' snapshots, console and requests, all of the test's own pages.

import { createServer } from "node:http";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, firefox, webkit } from "playwright";

const root = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const types = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json",
  ".wasm": "application/wasm",
};
const headers = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; " +
    "font-src 'self'; connect-src 'self'; manifest-src 'none'; worker-src 'none'; frame-src 'none'; " +
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; " +
    "require-trusted-types-for 'script'",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
};

const server = createServer(async (req, res) => {
  const path = decodeURIComponent(new URL(req.url, "http://x").pathname);
  const file = resolve(root, `.${path}`);
  const type = types[extname(file)];
  if (req.method !== "GET" || !file.startsWith(root + sep) || !type) {
    res.writeHead(404).end();
    return;
  }
  try {
    const body = await readFile(file);
    res.writeHead(200, { ...headers, "Content-Type": type }).end(body);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${server.address().port}/core-wasm/browser-test`;
const url = `${base}/index.html`;

const work = await mkdtemp(join(tmpdir(), "batonly-core-browser-test-"));
const launchOptions = {
  chromium: {},
  firefox: {
    env: { ...process.env, MOZ_APP_DATA: join(work, "app-data"), MOZ_LOCAL_APP_DATA: join(work, "local-app-data") },
  },
  webkit: {},
};

const all = { chromium, firefox, webkit };
const wanted = (process.env.BROWSERS || "chromium,firefox,webkit").split(",").map((b) => b.trim());
const traceDir = process.env.TRACE_DIR || "";
let failed = 0;
for (const name of wanted) {
  const type = all[name];
  if (!type) {
    console.log(`FAIL unknown browser ${name}`);
    failed++;
    continue;
  }
  let browser;
  let context;
  let tracing = false;
  const failedBefore = failed;
  const t0 = Date.now();
  const log = (what) => console.log(`diag ${name} t+${Date.now() - t0}ms: ${what}`);
  try {
    browser = await type.launch({ headless: true, ...launchOptions[name] });
    // One context: the key steps are page loads that share the origin's storage, as reloads and tabs do.
    context = await browser.newContext();
    if (traceDir) {
      await context.tracing.start({ screenshots: true, snapshots: true });
      tracing = true;
    }
    const problems = [];
    const watchPage = (page) => {
      page.on("console", (m) => {
        if (m.type() === "error") problems.push(m.text());
      });
      page.on("pageerror", (e) => problems.push(String(e)));
      page.on("crash", () => log(`page crashed: ${page.url()}`));
      page.on("close", () => log(`page closed: ${page.url()}`));
      return page;
    };
    const resultsOf = async (page) => {
      await page.waitForFunction(() => window.__results !== undefined, null, { timeout: 120_000 }).catch(async (e) => { console.log("status:", await page.textContent("#status").catch(() => "?")); throw e; });
      return page.evaluate(() => window.__results);
    };
    const page = watchPage(await context.newPage());
    await page.goto(url);
    const results = await resultsOf(page);
    const coreCount = results.length;

    // The friend's key (C32): make, reload, two tabs racing on one envelope, forget with another tab open, after.
    const keyStep = async (p, step, extra = "") => {
      log(`step ${step}${extra} starts`);
      await p.goto(`${base}/key.html?step=${step}${extra}`);
      const r = await resultsOf(p);
      log(`step ${step}${extra} done (${r.filter((x) => !x.ok).length} of ${r.length} failed)`);
      return r;
    };
    const keyResults = [];
    keyResults.push(...(await keyStep(page, "make")));
    keyResults.push(...(await keyStep(page, "reload")));
    const [tabA, tabB] = [watchPage(await context.newPage()), watchPage(await context.newPage())];
    const raced = await Promise.all([keyStep(tabA, "race", "&tab=a"), keyStep(tabB, "race", "&tab=b")]);
    keyResults.push(...raced.flat());
    const got = await Promise.all([tabA.evaluate(() => window.__got), tabB.evaluate(() => window.__got)]);
    keyResults.push({ name: "race: exactly one tab opened it", ok: got.filter((g) => g === "ok").length === 1, note: got.join() });
    await tabB.close();
    keyResults.push(...(await keyStep(tabA, "watch")));
    const forgot = await keyStep(page, "forget");
    for (const r of forgot) log(`forget: ${r.ok ? "ok" : "BAD"} ${r.name}${r.note ? ` (${r.note})` : ""}`);
    keyResults.push(...forgot);
    await tabA.waitForFunction(() => window.__gone === true, null, { timeout: 30_000 }).catch(async (e) => {
      log(`the watching tab was not told: ${e && e.message}`);
      log(`the watching tab is ${tabA.isClosed() ? "closed" : "open"}`);
      if (!tabA.isClosed()) {
        // A frozen page does not answer: give up on it after 5 s rather than hang.
        const state = await Promise.race([
          tabA.evaluate(async () => ({
            gone: window.__gone,
            told: window.__watchState ? window.__watchState() : "no state",
            visibility: document.visibilityState,
            focus: document.hasFocus(),
            databases: indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name) : "no list",
          })),
          new Promise((ok) => setTimeout(() => ok("no answer within 5 s (frozen?)"), 5_000)),
        ]).catch((e2) => `evaluate failed: ${e2 && e2.message}`);
        log(`the watching tab's state: ${JSON.stringify(state)}`);
      }
      const here = await page.evaluate(async () => ({
        visibility: document.visibilityState,
        databases: indexedDB.databases ? (await indexedDB.databases()).map((d) => d.name) : "no list",
      })).catch((e2) => `evaluate failed: ${e2 && e2.message}`);
      log(`the forgetting tab's state: ${JSON.stringify(here)}`);
      throw e;
    });
    log("the watching tab was told");
    keyResults.push(...(await tabA.evaluate(() => window.__afterGone())));
    keyResults.push(...(await keyStep(page, "after")));
    // A Forget cut short: the tab is closed while the tell waits; the next page start finishes the wipe first.
    keyResults.push(...(await keyStep(page, "make")));
    const cut = watchPage(await context.newPage());
    keyResults.push(...(await keyStep(cut, "forget-cut")));
    await cut.close();
    keyResults.push(...(await keyStep(page, "start", "&after=cut")));
    // A reload with only the mark set.
    keyResults.push(...(await keyStep(page, "make")));
    keyResults.push(...(await keyStep(page, "mark")));
    keyResults.push(...(await keyStep(page, "start", "&after=mark")));
    results.push(...keyResults.map((r) => ({ ...r, name: `key: ${r.name}` })));

    const bad = results.filter((r) => !r.ok);
    for (const r of bad) console.log(`FAIL ${name}: ${r.name}${r.note ? ` (${r.note})` : ""}`);
    for (const r of results.filter((r) => r.ok && r.note)) console.log(`note ${name}: ${r.name} (${r.note})`);
    for (const p of problems) console.log(`FAIL ${name}: page error: ${p}`);
    console.log(`${name} ${browser.version()}: ${results.length - bad.length} of ${results.length} checks pass`);
    if (bad.length || problems.length || coreCount < 100 || keyResults.length < 45) failed++;
  } catch (e) {
    console.log(`FAIL ${name}: ${e && e.message}`);
    failed++;
  } finally {
    if (tracing) {
      const keep = failed > failedBefore;
      try {
        if (keep) await mkdir(traceDir, { recursive: true });
        await context.tracing.stop(keep ? { path: join(traceDir, `${name}.zip`) } : {});
        if (keep) console.log(`trace ${name}: ${join(traceDir, `${name}.zip`)}`);
      } catch (e) {
        console.log(`trace ${name}: not kept (${e && e.message})`);
      }
    }
    await browser?.close();
  }
}
server.close();
await rm(work, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
