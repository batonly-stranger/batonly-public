// C3 (#1404) proof: what OpenClaw 2026.11.3 does with an image a friend's text
// names. Loads OpenClaw's own prompt-image code from the pinned package and
// runs it on throwaway folders. No gateway, no model, no network.
//
// Usage: OPENCLAW_STATE_DIR=<empty dir> node openclaw_prompt_images.mjs <openclaw package dir> <scratch dir>
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [pkg, scratch] = process.argv.slice(2);
if (!pkg || !scratch || !process.env.OPENCLAW_STATE_DIR) {
  console.error("usage: OPENCLAW_STATE_DIR=<empty dir> node openclaw_prompt_images.mjs <openclaw package dir> <scratch dir>");
  process.exit(2);
}
const version = JSON.parse(fs.readFileSync(path.join(pkg, "package.json"), "utf8")).version;
const dist = path.join(pkg, "dist");
// The chunk names carry a hash; find the one that defines the functions.
const chunk = fs.readdirSync(dist).find((f) => /^images-.*\.mjs$/.test(f)
  && fs.readFileSync(path.join(dist, f), "utf8").includes("function detectAndLoadPromptImages"));
const mod = await import(pathToFileURL(path.join(dist, chunk)).href);
const detectImageReferences = mod.r;
const detectAndLoadPromptImages = mod.n;

// A 1x1 PNG.
const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==", "base64");
const workspace = path.join(scratch, "workspace");
const elsewhere = path.join(scratch, "elsewhere");
fs.mkdirSync(workspace, { recursive: true });
fs.mkdirSync(elsewhere, { recursive: true });
fs.writeFileSync(path.join(workspace, "friend-photo.png"), png);
fs.writeFileSync(path.join(elsewhere, "owner-photo.png"), png);

console.log(`OpenClaw ${version}, chunk ${chunk}`);
const prompt = `Please look at ./friend-photo.png and also ${path.join(elsewhere, "owner-photo.png")}`;
console.log("references found in the text:", detectImageReferences(prompt).map((r) => r.raw));

for (const [label, input] of [["vision model", ["text", "image"]], ["text-only model", ["text"]]]) {
  for (const workspaceOnly of [true, false]) {
    const r = await detectAndLoadPromptImages({
      prompt,
      workspaceDir: workspace,
      agentWorkspaceDir: workspace,
      model: { input },
      maxBytes: 5 * 1024 * 1024,
      workspaceOnly,
      // What OpenClaw passes when workspaceOnly is off: its own media roots
      // plus the agent's workspace (getAgentScopedMediaLocalRoots).
      localRoots: workspaceOnly ? undefined : [workspace],
    });
    console.log(`${label}, workspaceOnly=${workspaceOnly}: ${r.images.length} image(s) given to the model, loaded=${r.loadedCount}, skipped=${r.skippedCount}`);
  }
}
