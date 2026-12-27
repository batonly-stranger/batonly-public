// The app declares macOS 13.0, whose web view is Safari 16.1's. This reads the BUILT bundle (our code, the Svelte
// runtime and every dependency) and fails on what that web view does not have. `pnpm build` runs it.
//
// Not flagged, because 16.1 has them: named groups, the `d` flag, `.at()`, `Object.hasOwn`, `structuredClone`,
// `replaceAll`, `toSorted` and its siblings. Not seen: a pattern or a name put together at run time, and Set's
// `union` / `intersection` / `difference` (names too common to tell apart).
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const STATICS = new Set([
  "Object.groupBy",
  "Map.groupBy",
  "Array.fromAsync",
  "Promise.withResolvers",
  "Promise.try",
  "AbortSignal.any",
  "RegExp.escape",
  "Intl.DurationFormat",
]);
const METHODS = new Set(["isWellFormed", "toWellFormed", "isSubsetOf", "isSupersetOf", "isDisjointFrom", "symmetricDifference", "transferToFixedLength", "requestClose", "showPopover", "togglePopover"]);

const lookBehind = (pattern) => /\(\?<[=!]/.test(pattern.replace(/\\\\/g, "").replace(/\\\(/g, ""));
const newGroupModifier = (pattern) => /\(\?[ims]*-?[ims]+:/.test(pattern.replace(/\\\\/g, "").replace(/\\\(/g, ""));

export function findNewSyntax(code) {
  const file = ts.createSourceFile("bundle.js", code, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const found = [];
  if (file.parseDiagnostics?.length) found.push("a file that can't be parsed");
  const pattern = (source, flags) => {
    if (lookBehind(source)) found.push("regex look-behind");
    if (newGroupModifier(source)) found.push("regex group modifier");
    if (flags.includes("v")) found.push("regex v flag");
  };
  const walk = (node) => {
    if (node.kind === ts.SyntaxKind.RegularExpressionLiteral) {
      const end = node.text.lastIndexOf("/");
      pattern(node.text.slice(1, end), node.text.slice(end + 1));
    }
    if ((ts.isNewExpression(node) || ts.isCallExpression(node)) && ts.isIdentifier(node.expression) && node.expression.text === "RegExp") {
      const [source, flags] = node.arguments ?? [];
      pattern(source && ts.isStringLiteralLike(source) ? source.text : "", flags && ts.isStringLiteralLike(flags) ? flags.text : "");
    }
    if (ts.isClassStaticBlockDeclaration(node)) found.push("class static block");
    if (ts.isPropertyAccessExpression(node)) {
      const name = node.name.text;
      if (ts.isIdentifier(node.expression) && STATICS.has(`${node.expression.text}.${name}`)) found.push(`${node.expression.text}.${name}`);
      if (METHODS.has(name)) found.push(`.${name}`);
    }
    ts.forEachChild(node, walk);
  };
  walk(file);
  return [...new Set(found)];
}

const CSS = [
  [/color-mix\(/, "color-mix()"],
  [/light-dark\(/, "light-dark()"],
  [/@property\b/, "@property"],
  [/@starting-style\b/, "@starting-style"],
  [/@scope\b/, "@scope"],
  [/:popover-open\b/, ":popover-open"],
  [/[{;}]\s*&/, "nested rule"],
];

export function findNewCss(css) {
  const bare = css.replace(/\/\*[\s\S]*?\*\//g, "").replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, '""');
  return CSS.filter(([re]) => re.test(bare)).map(([, name]) => name);
}

function files(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path) : [path];
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const all = files(process.argv[2] ?? "dist");
  const js = all.filter((f) => /\.m?js$/.test(f));
  if (js.length === 0) {
    console.error("scan-bundle: no built JavaScript found");
    process.exit(1);
  }
  let bad = 0;
  for (const f of [...js, ...all.filter((f) => f.endsWith(".css"))]) {
    const text = readFileSync(f, "utf8");
    for (const what of f.endsWith(".css") ? findNewCss(text) : findNewSyntax(text)) {
      console.error(`scan-bundle: ${f}: ${what} is newer than Safari 16.1 (macOS 13.0)`);
      bad++;
    }
  }
  if (bad > 0) process.exit(1);
  console.log(`scan-bundle: ${js.length} script file(s) hold nothing newer than Safari 16.1`);
}
