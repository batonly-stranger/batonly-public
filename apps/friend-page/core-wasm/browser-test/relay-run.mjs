// The relay connection (C31, #1432) in Chromium, Firefox and WebKit against a
// local relay (the real batonly-relay binary). CI only; nothing here ships.
//
//   cargo build --locked -p batonly-relay --bin batonly-relay && ../build.sh
//   pnpm install --frozen-lockfile && pnpm exec playwright install chromium firefox webkit
//   node relay-run.mjs              # all three
//   BROWSERS=webkit node relay-run.mjs
//   RELAY_BIN=/path/to/batonly-relay node relay-run.mjs
//
// The relay listens on 127.0.0.1 with `[browser] origins` naming the test
// page's address only, a 4-second idle rule and a 1-second ping, so a page
// that kept its connection open past the idle time shows the keepalive works.
// The owner's computer is played from Node with the same connection module
// and its own core. Per browser, in a fresh profile (a new device):
//
//  1. signs in and stays signed in past the relay's idle time, on one connection;
//  2. an envelope from the owner is opened, stored and acked;
//  3. a replayed envelope: the page stores one and stops before the ack; the
//     relay sends it again on the next connection; the core refuses it as
//     `envelope.replay`, the page acks it, and it took effect once. The same
//     bytes pushed again are a duplicate at the relay;
//  4. the relay restarts: the page reconnects by itself and catches up on
//     what the owner sent meanwhile;
//  5. tabs: a second tab takes the connection, the first gives it up (no
//     4009 fight); the second is closed and the first takes it back; every
//     tab is closed, the owner sends two, a new tab catches up on both;
//  6. refused: a page on an address the relay does not list never signs in;
//     a page whose clock is 10 minutes off is refused (`clock`) and keeps
//     trying; a link for another relay is refused before anything is dialled.
//
// Firefox gets its own data folders (MOZ_APP_DATA, MOZ_LOCAL_APP_DATA) in a
// fresh temp folder, as in run.mjs.

import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createServer as netServer } from "node:net";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, firefox, webkit } from "playwright";
import { loadCore } from "../../src/lib/core/core.js";
import { RelayConnection } from "../../src/relay/connection.mjs";

const root = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const repo = resolve(root, "../..");
const relayBin = process.env.RELAY_BIN || join(repo, "target/debug/batonly-relay");
const work = await mkdtemp(join(tmpdir(), "batonly-relay-browser-test-"));

const freePort = () =>
  new Promise((ok) => {
    const s = netServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => ok(port));
    });
  });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(f, ms, what) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await f();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out: ${what}`);
    await sleep(100);
  }
}

// ---- the page's server ----------------------------------------------------
const relayPort = await freePort();
const types = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".wasm": "application/wasm",
};
const headers = {
  // The friend's page's policy (N7), with connect-src naming the local relay
  // in place of the hosted one ('self' for the wasm file).
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; " +
    `font-src 'self'; connect-src 'self' ws://127.0.0.1:${relayPort}; manifest-src 'none'; worker-src 'none'; ` +
    "frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; " +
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
    res.writeHead(200, { ...headers, "Content-Type": type }).end(await readFile(file));
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const pagePort = server.address().port;
const pageOrigin = `http://127.0.0.1:${pagePort}`;
const pagePath = "/core-wasm/browser-test/relay.html";
const relayUrl = `ws://127.0.0.1:${relayPort}`;

// ---- the relay ------------------------------------------------------------
const config = join(work, "relay.toml");
await writeFile(
  config,
  [
    `listen = "127.0.0.1:${relayPort}"`,
    `db = ${JSON.stringify(join(work, "relay.db"))}`,
    `relay_id = "127.0.0.1"`,
    "[timeouts]",
    "idle_ms = 4000",
    "[browser]",
    `origins = ["${pageOrigin}"]`,
    "ping_ms = 1000",
    "",
  ].join("\n"),
);
let relay = null;
let relayLog = "";
async function startRelay() {
  relay = spawn(relayBin, ["serve", "--config", config], { stdio: ["ignore", "ignore", "pipe"] });
  relay.stderr.on("data", (d) => {
    relayLog = (relayLog + d).slice(-20_000);
  });
  await until(
    () =>
      fetch(`http://127.0.0.1:${relayPort}/health`).then(
        (r) => r.ok,
        () => false,
      ),
    20_000,
    "the relay starts",
  );
}
async function stopRelay() {
  if (!relay) return;
  const p = relay;
  relay = null;
  const gone = new Promise((ok) => p.once("exit", ok));
  p.kill("SIGTERM");
  await Promise.race([gone, sleep(5_000).then(() => p.kill("SIGKILL"))]);
}

// ---- the owner's computer, played from Node -------------------------------
const ownerCore = await loadCore(await readFile(join(root, "src/lib/core/batonly_core.wasm")));
const ownerPair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
const ownerId = Buffer.from(await crypto.subtle.exportKey("raw", ownerPair.publicKey)).toString("base64url");
const owner = new RelayConnection({
  relay: relayUrl,
  pageRelay: relayUrl,
  deviceId: ownerId,
  deviceKey: ownerPair.privateKey,
  onItem: async () => {},
  env: { locks: null, document: null, window: null },
});
let ownerSeq = 0;
async function seal(page, n) {
  return ownerCore.sealWith(ownerPair.privateKey, {
    from: ownerId,
    to: page.id,
    recipient_enc_pk: page.statement.enc_pk,
    ts: Date.now(),
    ttl: 3600,
    payload: { seq: ++ownerSeq, type: "a2a.request", body: { n } },
  });
}
const send = async (page, n) => owner.push(await seal(page, n));
// Several envelopes in a fixed order: all sealed first, then pushed in one
// go, so the order the relay sees never depends on how long a signature took.
const sendInOrder = async (page, ns) => {
  const envs = [];
  for (const n of ns) envs.push(await seal(page, n));
  return envs.map((e) => owner.push(e));
};

// ---- the checks -----------------------------------------------------------
const results = [];
const check = (browser, name, ok, note = "") => results.push({ browser, name, ok: !!ok, note });

async function openTab(context, { origin = pageOrigin, nowOffsetMs = 0 } = {}) {
  const page = await context.newPage();
  const problems = [];
  page.on("pageerror", (e) => problems.push(String(e)));
  page.on("console", (m) => {
    // A browser logs each failed or dropped WebSocket itself; those are the
    // test's own doing (the relay restarts, a tab gives up the connection).
    if (m.type() === "error" && !/websocket|establish a connection|was interrupted/i.test(m.text())) problems.push(m.text());
  });
  await page.goto(origin + pagePath);
  await page.waitForFunction(() => window.__ready === true, null, { timeout: 30_000 });
  const me = await page.evaluate((ownerId) => window.c31.init({ ownerId }), ownerId);
  await page.evaluate(
    (a) => window.c31.connect(a),
    { relay: `${relayUrl}/v1/ws`, pageRelay: relayUrl, nowOffsetMs },
  );
  return { page, me, problems };
}
const status = (tab) => tab.page.evaluate(() => window.c31.status());
const isOpen = async (tab) => (await status(tab)).state.status === "open";
const sameList = (a, b) => JSON.stringify(a) === JSON.stringify(b);

async function runBrowser(name, type, launchOptions) {
  const c = (n, ok, note) => check(name, n, ok, note);
  const browser = await type.launch({ headless: true, ...launchOptions });
  try {
    const context = await browser.newContext();
    // 1. Sign in, stay signed in.
    const a = await openTab(context);
    await until(() => isOpen(a), 20_000, "tab A signs in");
    await sleep(6_000);
    let s = await status(a);
    c("signs in and stays open past the relay's 4 s idle rule, on one connection", s.state.status === "open" && s.state.connects === 1, JSON.stringify(s.state));

    // 2. One envelope.
    await send(a.me, 1);
    await until(async () => (await status(a)).log.length === 1, 15_000, "envelope 1");
    c("an envelope from the owner is opened and stored", sameList((await status(a)).log, [1]));

    // 3. A replayed envelope.
    await a.page.evaluate(() => window.c31.failNextAfterCommit());
    const env2 = await seal(a.me, 2);
    await owner.push(env2);
    await until(async () => (await status(a)).replays >= 1, 20_000, "the replay of envelope 2");
    await until(() => isOpen(a), 20_000, "tab A back");
    s = await status(a);
    c("a stored envelope sent again is refused as a replay and acked; it took effect once", sameList(s.log, [1, 2]) && s.replays === 1 && s.state.connects === 2, JSON.stringify({ log: s.log, replays: s.replays, connects: s.state.connects }));
    const again = await owner.push(env2);
    await sleep(1_500);
    s = await status(a);
    c("the same bytes pushed again are a duplicate at the relay, and change nothing", again.duplicate === true && sameList(s.log, [1, 2]) && s.replays === 1);

    // 4. The relay restarts.
    await stopRelay();
    await until(async () => (await status(a)).state.status !== "open", 15_000, "tab A sees the relay go");
    await until(() => owner.state.status !== "open", 15_000, "the owner sees the relay go");
    const pushes = await sendInOrder(a.me, [3, 4]);
    await startRelay();
    await Promise.all(pushes);
    await until(async () => (await status(a)).log.length === 4, 40_000, "catch-up after the restart");
    s = await status(a);
    c("after a relay restart the page reconnects by itself and catches up", sameList(s.log, [1, 2, 3, 4]) && s.state.status === "open" && s.state.connects >= 3, JSON.stringify({ log: s.log, statuses: s.statuses.slice(-6) }));

    // 5. Tabs.
    const b = await openTab(context);
    await until(() => isOpen(b), 20_000, "tab B takes the connection");
    await until(async () => (await status(a)).state.status === "other_tab", 10_000, "tab A gives it up");
    await sleep(3_000);
    const sb = await status(b);
    const sa = await status(a);
    c("a second tab takes the connection and the first gives it up, with no fight", sb.state.status === "open" && sb.state.connects === 1 && sa.state.status === "other_tab", JSON.stringify({ a: sa.state, b: sb.state }));
    await send(a.me, 5);
    await until(async () => (await status(b)).log.length === 5, 15_000, "tab B gets envelope 5");
    await b.page.close();
    await until(() => isOpen(a), 20_000, "tab A takes it back");
    c("when that tab is closed, the first takes the connection back", true);
    await a.page.close();
    await send(a.me, 6);
    await send(a.me, 7);
    const d = await openTab(context);
    await until(async () => (await status(d)).log.length === 7, 20_000, "a new tab catches up");
    s = await status(d);
    c("with every tab closed the owner sends two; a new tab catches up, each once", sameList(s.log, [1, 2, 3, 4, 5, 6, 7]) && s.refusals.length === 0, JSON.stringify(s));
    for (const t of [a, b, d]) for (const p of t.problems) c(`page error: ${p}`, false);
    await d.page.evaluate(() => window.c31.stop());
    await context.close();

    // 6. Refused.
    const foreign = await browser.newContext();
    const f = await openTab(foreign, { origin: `http://localhost:${pagePort}` });
    await until(async () => (await status(f)).statuses.filter((x) => x === "connecting").length >= 2, 20_000, "the foreign page tries twice");
    s = await status(f);
    c("a page on an address the relay does not list never signs in, and keeps trying with waits", s.state.connects === 0 && s.state.status !== "open" && s.statuses.filter((x) => x === "connecting").length >= 2, JSON.stringify(s.state));
    await f.page.evaluate(() => window.c31.stop());
    await foreign.close();

    const skewed = await browser.newContext();
    const k = await openTab(skewed, { nowOffsetMs: 10 * 60_000 });
    await until(async () => (await status(k)).reasons.filter((r) => r === "clock").length >= 2, 20_000, "two clock refusals");
    s = await status(k);
    c("a page whose clock is 10 minutes off is refused, says it is the clock, and keeps trying", s.state.connects === 0 && s.reasons.every((r) => r === "clock") && Math.abs(s.state.clockOffMs + 600_000) < 60_000, JSON.stringify({ state: s.state, reasons: s.reasons }));
    const other = await k.page.evaluate((r) => window.c31.refusesOtherRelay(r), relayUrl);
    c("a link for another relay is refused before anything is dialled", sameList(other, ["relay.not_for_page", "relay.not_for_page"]), JSON.stringify(other));
    await k.page.evaluate(() => window.c31.stop());
    await skewed.close();
  } finally {
    await browser.close();
  }
}

const all = { chromium, firefox, webkit };
const launch = {
  chromium: {},
  firefox: { env: { ...process.env, MOZ_APP_DATA: join(work, "app-data"), MOZ_LOCAL_APP_DATA: join(work, "local-app-data") } },
  webkit: {},
};
const wanted = (process.env.BROWSERS || "chromium,firefox,webkit").split(",").map((b) => b.trim());
let failed = 0;
try {
  await startRelay();
  owner.start();
  await until(() => owner.state.status === "open", 20_000, "the owner signs in");
  for (const name of wanted) {
    if (!all[name]) {
      check(name, "known browser", false);
      continue;
    }
    try {
      await runBrowser(name, all[name], launch[name]);
    } catch (e) {
      check(name, `stopped: ${e && e.message}`, false);
    }
  }
} catch (e) {
  check("setup", `stopped: ${e && e.message}`, false);
} finally {
  owner.stop();
  await stopRelay();
  server.close();
  await rm(work, { recursive: true, force: true });
}
for (const r of results) {
  console.log(`${r.ok ? "ok  " : "FAIL"} ${r.browser}: ${r.name}${r.note && !r.ok ? ` (${r.note})` : ""}`);
  if (!r.ok) failed++;
}
const per = (b) => results.filter((r) => r.browser === b);
for (const b of wanted) console.log(`${b}: ${per(b).filter((r) => r.ok).length} of ${per(b).length} checks pass`);
if (failed) console.log(`relay log (last lines):\n${relayLog.split("\n").slice(-30).join("\n")}`);
process.exit(failed || results.length < wanted.length * 10 ? 1 : 0);
