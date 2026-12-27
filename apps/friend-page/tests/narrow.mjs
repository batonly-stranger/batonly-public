// A long owner name on a narrow screen (C33; Dee via C44, 15 Dec): the friend's page shortens a name over 30
// characters with an ellipsis, and no screen that shows the name breaks its layout at 320 px. In real browsers:
// every screen that shows the name (the list, the list with the agent off, its Forget question, the one-sentence
// screen, a card with its pass button, the back of a card, the table with the glove tags) is drawn with a
// 64-character name, with spaces and without, and measured:
//
//   - the page is no wider than the screen (no sideways scroll);
//   - every element with words lies inside the screen, and a glove tag inside its table;
//   - the name shows shortened, with its ellipsis, and never whole.
//
// And "Back with you" on a phone (#1791) at 360 and 412 px, a short piece and a long one: the piece is read in the
// page's own scroll, not in a box inside the card; the version line is whole; the friend's glove never covers the card.
//
//   node tests/narrow.mjs
//
// FRIEND_PAGE_BROWSERS (default chromium,firefox,webkit) picks the browsers. It serves the page's source from
// 127.0.0.1 (no build: the modules run as they are). Tests only: nothing of it ships.

import { createServer } from "node:http";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, firefox, webkit } from "playwright";

const root = fileURLToPath(new URL("..", import.meta.url));
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css", ".json": "application/json" };
const ENGINES = { chromium, firefox, webkit };
const browsers = (process.env.FRIEND_PAGE_BROWSERS ?? "chromium,firefox,webkit").split(",").map((s) => s.trim()).filter(Boolean);
const WIDTH = 320;
const NAMES = [
  "Maximiliana Alexandrina Konstantinopoulou Papadopoulou Wellington", // spaces
  "M".repeat(64), // one unbroken word
].map((n) => n.slice(0, 64));
const SCREENS = ["list", "list-off", "forget", "off", "connecting", "card", "piece", "pass-agent", "pass-owner", "list-paused", "hands-first", "hands-owner", "hands-off", "hands-declined", "hands-question", "hands-done", "hands-done-long"];

const server = createServer(async (req, res) => {
  let path;
  try {
    path = normalize(decodeURIComponent(new URL(req.url, "http://x").pathname));
  } catch {
    res.writeHead(400).end();
    return;
  }
  const file = join(root, path);
  const type = TYPES[extname(file)];
  // The terms' date is read from terms/release.json (C36, src/hands/terms-agree.mjs): that one file too.
  const releaseFile = path === `${sep}terms${sep}release.json`;
  if (!type || !file.startsWith(root) || !(releaseFile || path.startsWith(`${sep}src${sep}`) || path.startsWith(`${sep}tests${sep}narrow${sep}`))) {
    res.writeHead(404).end();
    return;
  }
  try {
    const body = await readFile(file);
    res.writeHead(200, { "content-type": type }).end(body);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const url = `http://127.0.0.1:${server.address().port}/tests/narrow/index.html`;

let failed = 0;
function expect(ok, what) {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}`);
  if (!ok) failed++;
}

const work = await mkdtemp(join(tmpdir(), "batonly-friend-page-narrow-"));
try {
  for (const b of browsers) {
    const engine = ENGINES[b];
    if (!engine) throw new Error(`unknown browser: ${b}`);
    const browser = await engine.launch(b === "firefox" ? { env: { ...process.env, MOZ_APP_DATA: join(work, "a"), MOZ_LOCAL_APP_DATA: join(work, "l") } } : {});
    try {
      const page = await browser.newPage({ viewport: { width: WIDTH, height: 700 } });
      const errors = [];
      page.on("pageerror", (e) => errors.push(String(e)));
      await page.goto(url);
      await page.waitForFunction(() => window.ready === true);
      for (const name of NAMES) {
        for (const s of SCREENS) {
          const r = await page.evaluate(([which, n, width]) => {
            window.draw(which, n);
            const out = { scroll: document.documentElement.scrollWidth, outside: [], tagsOutside: [], whole: false, shortened: false, terms: null };
            // The line at the Pass button (C36; Sam, 15 Dec, item 606; Dee, 15 Dec): from the top the button, the hint,
            // the line, then the card; the line directly under the hint, centred, as small and as dark as the hint, on
            // the screen without scrolling.
            const line = document.querySelector(".terms-line");
            if (line) {
              const hint = document.querySelector(".slide-hint").getBoundingClientRect();
              const pass = document.querySelector(".hands-pass .pass").getBoundingClientRect();
              const l = line.getBoundingClientRect();
              const cs = getComputedStyle(line);
              const hs = getComputedStyle(document.querySelector(".slide-hint"));
              const centre = (r) => r.left + r.width / 2;
              const textWidth = (() => { const r = document.createRange(); r.selectNodeContents(line); return r.getBoundingClientRect(); })();
              out.terms = {
                under: l.top >= hint.bottom - 0.5 && l.top - hint.bottom < 12,
                centred: Math.abs(centre(textWidth) - centre(pass)) < 2 && cs.textAlign === "center",
                size: cs.fontSize === hs.fontSize,
                colour: cs.color === hs.color,
                onScreen: l.bottom <= window.innerHeight + 0.5,
                buttonFirst: pass.bottom <= hint.top + 0.5,
                cardBelow: document.querySelector(".hands-table").getBoundingClientRect().top >= l.bottom - 0.5,
                underlined: getComputedStyle(line.querySelector("a")).textDecorationLine.includes("underline"),
                describes: document.querySelector(".hands-pass .pass").getAttribute("aria-describedby") === line.id,
              };
            }
            const text = document.getElementById("app").innerText;
            out.whole = text.includes(n);
            out.shortened = text.includes(`${n.slice(0, 29).trimEnd()}…`);
            for (const el of document.querySelectorAll("#app *")) {
              if (el.closest(".pass-stage")) continue; // the table is measured by its own rule below
              const own = [...el.childNodes].some((k) => k.nodeType === 3 && k.data.trim() !== "");
              if (!own) continue;
              const rect = el.getBoundingClientRect();
              if (rect.width === 0 && rect.height === 0) continue;
              if (rect.left < -0.5 || rect.right > width + 0.5) out.outside.push(`${el.className || el.tagName}: ${Math.round(rect.left)}..${Math.round(rect.right)}`);
            }
            for (const tag of document.querySelectorAll(".glove-tag")) {
              if (tag.textContent === "") continue;
              const t = tag.getBoundingClientRect();
              // a tag inside its table; the small glove beside the table (C36, "Sam has it") inside the screen
              const st = tag.closest(".pass-stage")?.getBoundingClientRect() ?? { left: 0, right: width };
              if (t.left < st.left - 0.5 || t.right > st.right + 0.5) out.tagsOutside.push(`${tag.textContent}: ${Math.round(t.left)}..${Math.round(t.right)}`);
            }
            return out;
          }, [s, name, WIDTH]);
          const what = `${b}, ${s}, a 64-character name ${name.includes(" ") ? "with spaces" : "in one word"}`;
          expect(r.scroll <= WIDTH, `${what}: no sideways scroll (${r.scroll} px)`);
          expect(r.outside.length === 0, `${what}: every line inside the screen${r.outside.length ? ` (${r.outside.join("; ")})` : ""}`);
          expect(r.tagsOutside.length === 0, `${what}: the glove tags inside the table${r.tagsOutside.length ? ` (${r.tagsOutside.join("; ")})` : ""}`);
          expect(!r.whole, `${what}: the whole name is never shown`);
          expect(r.shortened, `${what}: the shortened name, with its ellipsis`);
          if (s === "hands-first") {
            expect(r.terms !== null, `${what}: the terms line is on a first card`);
            for (const [k, ok] of Object.entries(r.terms ?? {})) expect(ok, `${what}: the terms line ${k}`);
          }
        }
      }
      // "‹ All cards" (#1791; Dee, 16 Dec, on Tess's real Pixel and iPhone), at 360 and 412 px: a quiet purple link with
      // no border and a 44 by 44 px press area; after a pass with a finger or a mouse, focus is on the heading and no
      // ring shows on it; after a pass with the keyboard, focus is on it and its ring shows (C41's rule).
      for (const width of [360, 412]) {
        await page.setViewportSize({ width, height: 780 });
        await page.evaluate(() => window.draw("hands-first", "Sam"));
        const look = await page.evaluate(() => {
          const e = document.querySelector(".hands-back");
          const cs = getComputedStyle(e);
          const r = e.getBoundingClientRect();
          return { border: cs.borderTopStyle, color: cs.color, line: cs.textDecorationLine, w: r.width, h: r.height };
        });
        const what = `${b}, ${width} px, "‹ All cards"`;
        expect(look.border === "none" && look.color === "rgb(85, 70, 232)" && look.line.includes("underline"), `${what}: a purple link, no border (${JSON.stringify(look)})`);
        expect(look.w >= 44 && look.h >= 44, `${what}: a press area of at least 44 by 44 px (${Math.round(look.w)} by ${Math.round(look.h)})`);
        // a pass with a mouse or a finger
        await page.click(".hands-pass .pass");
        await page.evaluate(() => window.hands.receive({ type: "task", task: { id: "t2", cardId: "trip-plan", hand: "agent", state: "working", versions: [] } }));
        const byPointer = await page.evaluate(() => ({ on: document.activeElement === document.body ? "page" : document.activeElement?.className, ring: document.querySelector(".hands-back").matches(":focus-visible") }));
        // Chromium gives the pressed button focus and the table hands it on; WebKit (Safari) focuses no pressed button.
        // Either way the pass was made with a pointer, so the heading takes focus when it shows (Randy, #1791).
        expect(byPointer.on === "hands-heading" && !byPointer.ring, `${what}: after a pass with a pointer, focus on the heading, never a ring on "‹ All cards" (${JSON.stringify(byPointer)})`);
        // an activation with no key and no pointer (as a screen reader makes), after an earlier tap: C41's rule
        await page.evaluate(() => window.draw("hands-first", "Sam"));
        await page.click(".hands-pass .slide-hint"); // a tap on the table first (its words, no control)
        const byAt = await page.evaluate(() => { const p = document.querySelector(".hands-pass .pass"); p.focus(); p.click(); return document.activeElement === document.querySelector(".hands-back"); });
        expect(byAt, `${what}: after an activation with no key and no pointer, focus on it (C41's rule)`);
        // a pass by sliding the card up with a finger or a mouse: a pointerup and no click (Randy)
        await page.evaluate(() => window.draw("hands-first", "Sam"));
        const crd = await page.locator(".crd").boundingBox();
        await page.mouse.move(crd.x + crd.width / 2, crd.y + crd.height / 2);
        await page.mouse.down();
        for (let k = 1; k <= 8; k++) await page.mouse.move(crd.x + crd.width / 2, crd.y + crd.height / 2 - 30 * k);
        await page.mouse.up();
        await page.evaluate(() => window.hands.receive({ type: "task", task: { id: "t2", cardId: "trip-plan", hand: "agent", state: "working", versions: [] } }));
        const bySlide = await page.evaluate(() => ({ on: document.activeElement?.className, ring: document.querySelector(".hands-back").matches(":focus-visible") }));
        expect(bySlide.on === "hands-heading" && !bySlide.ring, `${what}: after a pass by sliding the card up, focus on the heading, never a ring on "‹ All cards" (${JSON.stringify(bySlide)})`);
        // a pass with the keyboard
        await page.evaluate(() => window.draw("hands-first", "Sam"));
        await page.evaluate(() => document.activeElement?.blur());
        for (let i = 0; i < 30 && !(await page.evaluate(() => document.activeElement?.classList.contains("pass"))); i++) await page.keyboard.press(b === "webkit" ? "Alt+Tab" : "Tab");
        await page.keyboard.press("Enter");
        const byKey = await page.evaluate(() => { const e = document.querySelector(".hands-back"); return { on: document.activeElement === e, ring: e.matches(":focus-visible"), outline: getComputedStyle(e).outlineStyle }; });
        expect(byKey.on && byKey.ring && byKey.outline !== "none", `${what}: after a pass with the keyboard, focus on it with its ring (${JSON.stringify(byKey)})`);
      }
      // Back with you on a phone (C37; #1791, Tess on a real Android phone): at 360 and 412 px, a short piece and a long
      // one. Once the card has turned (data-reading), the piece is read in the page's own scroll: the card does not
      // scroll inside, every line of the piece is inside the card, the version line is whole (inside the card's padding,
      // clear of its round corner), and the friend's glove is under the card, never over it.
      for (const width of [360, 412]) {
        await page.setViewportSize({ width, height: 780 });
        for (const s of ["hands-done", "hands-done-long"]) {
          await page.evaluate((which) => window.draw(which, "Sam"), s);
          await page.waitForSelector(".pass-stage[data-reading]", { timeout: 5000 });
          const r = await page.evaluate(() => {
            const box = (sel) => document.querySelector(sel).getBoundingClientRect();
            const bk = document.querySelector(".face.bk");
            const card = bk.getBoundingClientRect();
            const version = box(".version-line");
            const glove = box(".slot.near .glove");
            const agent = box(".slot.far .glove");
            const lines = [...document.querySelectorAll(".back-of-card .piece *")].filter((e) => e.childNodes.length && [...e.childNodes].some((k) => k.nodeType === 3 && k.data.trim()));
            const out = lines.filter((e) => { const q = e.getBoundingClientRect(); return q.left < card.left - 0.5 || q.right > card.right + 0.5 || q.top < card.top - 0.5 || q.bottom > card.bottom + 0.5; });
            const pad = parseFloat(getComputedStyle(bk).paddingLeft);
            return {
              innerScroll: bk.scrollHeight > bk.clientHeight + 1 || getComputedStyle(bk).overflowY === "auto" || getComputedStyle(bk).overflowY === "scroll",
              outside: out.map((e) => e.textContent.slice(0, 30)),
              versionWhole: version.left >= card.left + pad - 0.5 && version.right <= card.right - pad + 0.5,
              gloveUnder: glove.top >= card.bottom - 0.5,
              agentGap: Math.round(card.top - agent.bottom),
              sideways: document.documentElement.scrollWidth > window.innerWidth,
              pageScrolls: document.documentElement.scrollHeight > window.innerHeight,
            };
          });
          const what = `${b}, ${width} px, Back with you, a ${s.endsWith("long") ? "long" : "short"} piece`;
          expect(!r.innerScroll, `${what}: the card does not scroll inside; the page does`);
          expect(r.outside.length === 0, `${what}: every line of the piece inside the card${r.outside.length ? ` (${r.outside.join("; ")})` : ""}`);
          expect(r.versionWhole, `${what}: the version line whole, inside the card's padding`);
          expect(r.gloveUnder, `${what}: the friend's glove under the card, never over it`);
          // Dee, 16 Dec: the space between the agent's glove and the flat card is half what the turning card left (80 px)
          expect(r.agentGap >= 24 && r.agentGap <= 48, `${what}: the space under the agent's glove halved (${r.agentGap} px)`);
          expect(!r.sideways, `${what}: no sideways scroll`);
          if (s.endsWith("long")) expect(r.pageScrolls, `${what}: a long piece is read in the page's own scroll`);
        }
      }
      await page.setViewportSize({ width: WIDTH, height: 700 });
      expect(errors.length === 0, `${b}: no script error${errors.length ? ` (${errors.join("; ")})` : ""}`);
    } finally {
      await browser.close();
    }
  }
} finally {
  server.close();
  await rm(work, { recursive: true, force: true });
}
if (failed) {
  console.error(`${failed} check(s) failed`);
  process.exit(1);
}
console.log("all narrow-screen checks passed");
