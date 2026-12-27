// Builds the friend's page for one address or both (deploy/targets.mjs):
//
//   node scripts/build.mjs              both, test then production
//   node scripts/build.mjs test         one
//
// A production build stops unless the terms pages may be released (C75;
// scripts/check-terms.mjs --release says why).
//
// For each: vite build into dist/<target>/, the `_headers` file the host
// reads, the checks of scripts/check-dist.mjs, and the hash of every file,
// printed and written to dist/<target>.SHA256SUMS (outside what is served).
// The last line is the build's hash: the SHA-256 of that SHA256SUMS file.
// Two builds of one commit give the same hashes (CI builds twice and compares).

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import { cloudflareHeadersFile } from "../deploy/headers.mjs";
import { target } from "../deploy/targets.mjs";
import { checkDist, checkSource, checkStyles } from "./check-dist.mjs";
import { loadPages } from "./terms.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));

/** @param {string} dir */
function walk(dir) {
  /** @type {string[]} */
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

/**
 * The SHA256SUMS text of a directory: one `<sha256>  <path>` line per file,
 * paths with `/`, sorted by their bytes so every machine sorts alike.
 * @param {string} dist
 */
export function sha256sums(dist) {
  const lines = walk(dist).map((f) => {
    const path = relative(dist, f).split("\\").join("/");
    return [path, createHash("sha256").update(readFileSync(f)).digest("hex")];
  });
  lines.sort(([a], [b]) => (Buffer.compare(Buffer.from(a ?? ""), Buffer.from(b ?? ""))));
  return lines.map(([p, h]) => `${h}  ${p}\n`).join("");
}

/** @param {"test" | "production" | "custom"} name */
async function buildOne(name) {
  // custom (FRIEND_PAGE_RELAY, FRIEND_PAGE_ORIGIN) is never built unless
  // named: a tester's own relay, never deployed (the relay-operations runbook, private repository).
  const t = target(name);
  if (name === "custom") process.stdout.write(`custom build for ${t.origin}, relay ${t.relay}: for a tester's own relay only, never deployed\n`);
  // The real address never gets the terms pages (the friend's terms, the Beta
  // Terms, the Privacy notice) unless approved and free of placeholders (C75). CI's own check build of production (ci.yml, job
  // friend page) says FRIEND_PAGE_DRAFT_TERMS=allow; nothing that deploys may.
  if (name === "production") {
    const { problems } = loadPages();
    if (problems.length > 0 && process.env.FRIEND_PAGE_DRAFT_TERMS !== "allow") {
      for (const p of problems) console.error(`error: ${p}`);
      throw new Error("the production build needs approved terms pages (apps/friend-page/terms/release.json)");
    }
  }
  process.env.FRIEND_PAGE_TARGET = name;
  await build({ root, configFile: join(root, "vite.config.ts"), logLevel: "warn", mode: "production" });
  const dist = join(root, "dist", name);
  writeFileSync(join(dist, "_headers"), cloudflareHeadersFile(name));
  const problems = [...checkSource(join(root, "src")), ...checkDist(name, dist), ...checkStyles(join(root, "src"), dist)];
  if (problems.length) {
    for (const p of problems) console.error(`error: ${p}`);
    throw new Error(`the ${name} build is not fit to ship`);
  }
  const sums = sha256sums(dist);
  writeFileSync(join(root, "dist", `${name}.SHA256SUMS`), sums);
  const buildHash = createHash("sha256").update(sums).digest("hex");
  process.stdout.write(`\n${name} build (dist/${name}):\n${sums}`);
  process.stdout.write(`build hash ${name}: ${buildHash}\n`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const names = process.argv.length > 2 ? process.argv.slice(2) : ["test", "production"];
  for (const name of names) await buildOne(/** @type {"test" | "production" | "custom"} */ (name));
}
