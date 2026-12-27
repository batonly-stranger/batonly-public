// Table test for the `changes` job script in .github/workflows/ci.yml: path lists to the
// outputs code / ui / windows (and, where a case names it, desktop_rust). It reads the script out of the workflow file itself, so the
// table runs against what CI runs. Run: node scripts/ci/test-changes-script.js (node 20+, no packages).
// Cases are grouped by the rule they pin: front-end-only fast path (B1 extension list, B2 docs
// are not front end, B3 phase push keeps the Windows leg), docs-only, tiers and pushes.
const fs = require('fs');
const path = require('path');
const yml = fs.readFileSync(path.join(__dirname, '..', '..', '.github', 'workflows', 'ci.yml'), 'utf8');
const start = yml.indexOf('          script: |\n', yml.indexOf('\n  changes:')) + '          script: |\n'.length;
const body = [];
for (const l of yml.slice(start).split('\n')) {
  if (l.trim() && !l.startsWith(' '.repeat(12))) break;
  body.push(l.startsWith(' '.repeat(12)) ? l.slice(12) : l);
}
const B64 = (t) => Buffer.from(t).toString('base64');
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
async function run(ctx, github) {
  const out = {};
  const core = { setOutput: (k, v) => { out[k] = v; }, notice: () => {}, warning: () => {} };
  await new AsyncFunction('context', 'github', 'core', body.join('\n'))(ctx, github, core);
  return out;
}
const mkGithub = (o) => ({
  paginate: async () => o.prFiles || [],
  rest: {
    pulls: { listFiles: null, get: async () => ({ data: { changed_files: (o.prFiles || []).length } }) },
    repos: {
      getContent: async ({ path }) => { if (o.contentFail || !(path in (o.base || {}))) throw new Error('404'); return { data: { type: 'file', encoding: 'base64', content: B64(o.base[path]) } }; },
      compareCommitsWithBasehead: async () => { if (o.cmpFail) throw new Error('boom'); return { data: { files: o.files || [], total_commits: o.commits || 1 } }; },
    },
  },
});
const pushCtx = (extra = {}) => ({ eventName: 'push', ref: 'refs/heads/feature/phase2-compute-offload', sha: 'abc', repo: { owner: 'o', repo: 'r' }, payload: { before: 'def', forced: false, ...extra } });
const prCtx = (ref = 'x') => ({ eventName: 'pull_request', repo: { owner: 'o', repo: 'r' }, payload: { pull_request: { number: 5, head: { ref }, base: { sha: 'abc', ref: 'feature/phase2-compute-offload' } } } });
const t = (name, ctx, o, want, extra) => ({ name, ctx, o, want, extra });
const F = (filename, patch = '+x', status = 'modified', extra = {}) => ({ filename, patch, status, ...extra });
const X = (code, ui, windows) => ({ code, ui, windows });
const cases = [
  // --- B1: only listed front-end extensions under apps/desktop/src/ qualify
  t('B1 svelte+ts only', prCtx(), { prFiles: [F('apps/desktop/src/components/A.svelte'), F('apps/desktop/src/lib/payInstead.ts')] }, X('false', 'true', 'false')),
  t('B1 css/html/svg/png/woff2', prCtx(), { prFiles: [F('apps/desktop/src/a.css'), F('apps/desktop/src/i.html'), F('apps/desktop/src/x.svg'), F('apps/desktop/src/p.png'), F('apps/desktop/src/f.woff2')] }, X('false', 'true', 'false')),
  t('B1 upper-case extension', prCtx(), { prFiles: [F('apps/desktop/src/A.SVELTE')] }, X('false', 'true', 'false')),
  t('B1 .rs under src + svelte runs everything', prCtx(), { prFiles: [F('apps/desktop/src/native.rs'), F('apps/desktop/src/App.svelte')] }, X('true', 'true', 'true')),
  t('B1 Cargo.toml under src', prCtx(), { prFiles: [F('apps/desktop/src/Cargo.toml'), F('apps/desktop/src/a.ts')] }, X('true', 'true', 'true')),
  t('B1 lock file under src', prCtx(), { prFiles: [F('apps/desktop/src/pnpm-lock.yaml'), F('apps/desktop/src/a.ts')] }, X('true', 'true', 'true')),
  t('B1 Cargo.lock under src', prCtx(), { prFiles: [F('apps/desktop/src/Cargo.lock')] }, X('true', 'true', 'true')),
  t('B1 json under src/lib (read by Rust)', prCtx(), { prFiles: [F('apps/desktop/src/lib/lookalike.json')] }, X('true', 'true', 'true')),
  t('B1 sh script under src', prCtx(), { prFiles: [F('apps/desktop/src/run.sh'), F('apps/desktop/src/a.ts')] }, X('true', 'true', 'true')),
  t('B1 no extension', prCtx(), { prFiles: [F('apps/desktop/src/Makefile')] }, X('true', 'true', 'true')),
  t('B1 path with ..', prCtx(), { prFiles: [F('apps/desktop/src/../src-tauri/a.ts')] }, X('true', 'true', 'true')),
  t('B1 src-tauri', prCtx(), { prFiles: [F('apps/desktop/src-tauri/src/a.rs')] }, X('true', 'true', 'true')),
  t('friend page core (a workspace crate)', prCtx(), { prFiles: [F('apps/friend-page/core-wasm/src/lib.rs')] }, X('true', 'true', 'true')),
  t('friend page core wrapper only', prCtx(), { prFiles: [F('apps/friend-page/src/lib/core/core.js')] }, X('true', 'true', 'false')),
  t('friend terms file only (C75: the page is built from it, not a doc)', prCtx(), { prFiles: [F('apps/friend-page/terms/friend-terms.md')] }, X('true', 'true', 'false')),
  t('friend page relay connection only (C31)', prCtx(), { prFiles: [F('apps/friend-page/src/relay/connection.mjs')] }, X('true', 'true', 'false')),
  t('B1 src-tauri ts-looking file', prCtx(), { prFiles: [F('apps/desktop/src-tauri/a.ts')] }, X('true', 'true', 'true')),
  t('B1 outside src: package.json', prCtx(), { prFiles: [F('apps/desktop/package.json')] }, X('true', 'true', 'false')),
  t('B1 lib ts + workflow (lib is a Windows path, as before)', prCtx(), { prFiles: [F('apps/desktop/src/lib/a.ts'), F('.github/workflows/release.yml')] }, X('true', 'true', 'true')),
  t('B1 ts + rs crate', prCtx(), { prFiles: [F('apps/desktop/src/lib/a.ts'), F('crates/c/src/a.rs')] }, X('true', 'true', 'true')),
  t('B1 ts + workflow', prCtx(), { prFiles: [F('apps/desktop/src/a.ts'), F('.github/workflows/release.yml')] }, X('true', 'true', 'false')),
  t('B1 ts + scripts/release', prCtx(), { prFiles: [F('apps/desktop/src/a.ts'), F('scripts/release/x.sh')] }, X('true', 'true', 'true')),
  t('B1 rename ts -> crates .rs', prCtx(), { prFiles: [F('apps/desktop/src/a.ts', '+x', 'renamed', { previous_filename: 'crates/c/src/a.rs' })] }, X('true', 'true', 'true')),
  t('B1 rename crates .rs -> ts', prCtx(), { prFiles: [F('crates/c/src/a.rs', '+x', 'renamed', { previous_filename: 'apps/desktop/src/a.ts' })] }, X('true', 'true', 'true')),
  t('B1 rename ts -> ts', prCtx(), { prFiles: [F('apps/desktop/src/b.ts', '+x', 'renamed', { previous_filename: 'apps/desktop/src/a.ts' })] }, X('false', 'true', 'false')),
  t('B1 300 files all ts (under 3000)', prCtx(), { prFiles: Array.from({ length: 300 }, (_, i) => F(`apps/desktop/src/a${i}.ts`)) }, X('false', 'true', 'false')),
  // --- B2: docs, markdown and README files are not front end
  t('B2 .github/README.md + svelte', prCtx(), { prFiles: [F('.github/README.md'), F('apps/desktop/src/App.svelte')] }, X('true', 'true', 'false')),
  t('B2 scripts/README.md + ts', prCtx(), { prFiles: [F('scripts/README.md'), F('apps/desktop/src/a.ts')] }, X('true', 'true', 'false')),
  t('B2 src-tauri/README.md + ts', prCtx(), { prFiles: [F('apps/desktop/src-tauri/README.md'), F('apps/desktop/src/a.ts')] }, X('true', 'true', 'true')),
  t('B2 docs/native.rs + ts', prCtx(), { prFiles: [F('docs/native.rs'), F('apps/desktop/src/a.ts')] }, X('true', 'true', 'false')),
  t('B2 docs md + ts (no mixing)', prCtx(), { prFiles: [F('docs/dev/x.md'), F('apps/desktop/src/a.ts')] }, X('true', 'true', 'false')),
  t('B2 docs/protocol md + ts', prCtx(), { prFiles: [F('docs/protocol/relay.md'), F('apps/desktop/src/a.ts')] }, X('true', 'true', 'false')),
  t('B1 README.md only under src', prCtx(), { prFiles: [F('apps/desktop/src/README.md')] }, X('true', 'true', 'true')),
  t('B1 README.md under src + docs md', prCtx(), { prFiles: [F('apps/desktop/src/README.md'), F('docs/dev/x.md')] }, X('true', 'true', 'true')),
  t('B1 markdown under src/lib + ts', prCtx(), { prFiles: [F('apps/desktop/src/lib/NOTES.md'), F('apps/desktop/src/a.ts')] }, X('true', 'true', 'true')),
  // --- docs-only stays as before
  t('docs only', prCtx(), { prFiles: [F('docs/dev/x.md')] }, X('false', 'false', 'false')),
  t('docs + root README', prCtx(), { prFiles: [F('docs/dev/x.md'), F('README.md')] }, X('false', 'false', 'false')),
  t('docs/protocol md only', prCtx(), { prFiles: [F('docs/protocol/relay.md')] }, X('true', 'true', 'false')),
  t('compiled doc ui-contract.md', prCtx(), { prFiles: [F('docs/dev/ui-contract.md')] }, X('true', 'true', 'true')),
  t('test-read doc guard.md', prCtx(), { prFiles: [F('docs/dev/guard.md')] }, X('true', 'true', 'true')),
  t('docs + a .rs', prCtx(), { prFiles: [F('docs/dev/x.md'), F('crates/c/src/a.rs')] }, X('true', 'true', 'true')),
  // --- B3: a push to the phase branch runs everything and keeps the tier rule's Windows answer
  t('B3 push: src/lib/api.ts only keeps Windows', pushCtx(), { files: [F('apps/desktop/src/lib/api.ts')] }, X('true', 'true', 'true')),
  t('B3 push: svelte only keeps Windows', pushCtx(), { files: [F('apps/desktop/src/components/A.svelte')] }, X('true', 'true', 'false')),
  t('B3 push: product rust', pushCtx(), { files: [F('crates/c/src/model.rs')] }, X('true', 'true', 'true')),
  t('B3 push: docs only', pushCtx(), { files: [F('docs/dev/x.md')] }, X('true', 'true', 'false')),
  t('B3 push: before zeros (unknown)', pushCtx({ before: '0000000000000000000000000000000000000000' }), { files: [F('apps/desktop/src/a.ts')] }, X('true', 'true', 'true')),
  t('B3 push: compare throws', pushCtx(), { cmpFail: true }, X('true', 'true', 'true')),
  t('develop push', { ...pushCtx(), ref: 'refs/heads/develop' }, { files: [F('apps/desktop/src/a.ts')] }, X('true', 'true', 'true')),
  // --- tiers (unchanged by the fast path)
  t('tier: test-only crates/tests', prCtx(), { prFiles: [F('crates/c/tests/pin_hold.rs')], base: { 'crates/c/tests/pin_hold.rs': 'fn a(){}' } }, X('true', 'true', 'false')),
  t('tier: test mentions windows in base', prCtx(), { prFiles: [F('crates/c/src/x_tests.rs')], base: { 'crates/c/src/x_tests.rs': '#[cfg(windows)] fn w(){}' } }, X('true', 'true', 'true')),
  t('tier: batch branch, tests only', prCtx('batch/w2-10'), { prFiles: [F('crates/c/tests/t.rs')], base: { 'crates/c/tests/t.rs': 'x' } }, X('true', 'true', 'true')),
  t('tier: batch branch, front end only', prCtx('batch/w2-11'), { prFiles: [F('apps/desktop/src/a.ts')] }, X('false', 'true', 'false')),
  t('tier: product src', prCtx(), { prFiles: [F('crates/c/src/a.rs')] }, X('true', 'true', 'true')),
  t('tier: Cargo.lock', prCtx(), { prFiles: [F('Cargo.lock')] }, X('true', 'true', 'true')),
  // --- light PR matrix (12 Dec 2026): the Windows leg on the tip and on merge-train/ batches (the live sandbox legs moved to the ops repo)
  t('light: PR touching the sandbox crate', prCtx(), { prFiles: [F('crates/batonly-sandbox/src/a.rs')] }, X('true', 'true', 'true')),
  t('light: PR touching winpipe only', prCtx(), { prFiles: [F('crates/batonly-winpipe/src/a.rs')] }, X('true', 'true', 'true')),
  t('light: PR touching neither', prCtx(), { prFiles: [F('crates/c/src/a.rs')] }, X('true', 'true', 'true')),
  t('light: merge-train PR, product rust', prCtx('merge-train/w3'), { prFiles: [F('crates/c/src/a.rs')] }, X('true', 'true', 'true')),
  t('light: merge-train PR, tests only (Windows anyway)', prCtx('merge-train/w3'), { prFiles: [F('crates/c/tests/t.rs')], base: { 'crates/c/tests/t.rs': 'x' } }, X('true', 'true', 'true')),
  t('light: merge-train PR, docs only (filters kept)', prCtx('merge-train/w3'), { prFiles: [F('docs/dev/x.md')] }, X('false', 'false', 'true')),
  t('light: merge-train PR, front end only (filters kept)', prCtx('merge-train/w3'), { prFiles: [F('apps/desktop/src/a.ts')] }, X('false', 'true', 'false')),
  t('light: branch merely named like it', prCtx('feature/merge-train/w3'), { prFiles: [F('crates/c/src/a.rs')] }, X('true', 'true', 'true')),
  t('light: tip push brings the sandbox crate', pushCtx(), { files: [F('crates/batonly-sandbox/src/a.rs')] }, X('true', 'true', 'true')),
  t('light: tip push brings winpipe', pushCtx(), { files: [F('crates/batonly-winpipe/src/a.rs')] }, X('true', 'true', 'true')),
  t('light: tip push brings ci.yml', pushCtx(), { files: [F('.github/workflows/ci.yml')] }, X('true', 'true', 'true')),
  t('light: tip push, other code', pushCtx(), { files: [F('crates/c/src/a.rs')] }, X('true', 'true', 'true')),
  t('light: tip push, range unknown', pushCtx(), { cmpFail: true }, X('true', 'true', 'true')),
  t('light: merge-train push', { ...pushCtx(), ref: 'refs/heads/merge-train/w3' }, { files: [F('docs/dev/x.md')] }, X('true', 'true', 'true')),
  t('light: develop push', { ...pushCtx(), ref: 'refs/heads/develop' }, { files: [F('docs/dev/x.md')] }, X('true', 'true', 'true')),
  // --- desktop crate tests on a quick PR (16 Dec 2026, trains 166 and 1785's review): any change but docs only
  t('desktop rust: src-tauri file', prCtx(), { prFiles: [F('apps/desktop/src-tauri/src/a.rs')] }, X('true', 'true', 'true'), { desktop_rust: 'true' }),
  t('desktop rust: api.ts alone (front end only)', prCtx(), { prFiles: [F('apps/desktop/src/lib/api.ts')] }, X('false', 'true', 'false'), { desktop_rust: 'true' }),
  t('desktop rust: api.ts renamed away', prCtx(), { prFiles: [F('apps/desktop/src/lib/api2.ts', '+x', 'renamed', { previous_filename: 'apps/desktop/src/lib/api.ts' })] }, X('false', 'true', 'false'), { desktop_rust: 'true' }),
  t('desktop rust: renamed into api.ts', prCtx(), { prFiles: [F('apps/desktop/src/lib/api.ts', '+x', 'renamed', { previous_filename: 'apps/desktop/src/lib/old.ts' })] }, X('false', 'true', 'false'), { desktop_rust: 'true' }),
  t('desktop rust: renamed into src-tauri', prCtx(), { prFiles: [F('apps/desktop/src-tauri/src/b.rs', '+x', 'renamed', { previous_filename: 'crates/c/src/b.rs' })] }, X('true', 'true', 'true'), { desktop_rust: 'true' }),
  t('desktop rust: a front-end file the tests read (svelte)', prCtx(), { prFiles: [F('apps/desktop/src/components/ShareDialog.svelte')] }, X('false', 'true', 'false'), { desktop_rust: 'true' }),
  t('desktop rust: JSON under src/lib', prCtx(), { prFiles: [F('apps/desktop/src/lib/lookalike.json')] }, X('true', 'true', 'true'), { desktop_rust: 'true' }),
  t('desktop rust: a crate', prCtx(), { prFiles: [F('crates/c/src/a.rs')] }, X('true', 'true', 'true'), { desktop_rust: 'true' }),
  t('desktop rust: Cargo.lock', prCtx(), { prFiles: [F('Cargo.lock')] }, X('true', 'true', 'true'), { desktop_rust: 'true' }),
  t('desktop rust: scripts/release', prCtx(), { prFiles: [F('scripts/release/package.py')] }, X('true', 'true', 'true'), { desktop_rust: 'true' }),
  t('desktop rust: a compiled doc (threat model)', prCtx(), { prFiles: [F('docs/security/threat-model.md')] }, X('true', 'true', 'true'), { desktop_rust: 'true' }),
  t('desktop rust: a compiled doc (protocol errors)', prCtx(), { prFiles: [F('docs/protocol/errors.md')] }, X('true', 'true', 'false'), { desktop_rust: 'true' }),
  t('desktop rust: docs only', prCtx(), { prFiles: [F('docs/dev/x.md')] }, X('false', 'false', 'false'), { desktop_rust: 'false' }),
  t('desktop rust: phase push', pushCtx(), { files: [F('docs/dev/x.md')] }, X('true', 'true', 'false'), { desktop_rust: 'true' }),
  t('desktop rust: develop push', { ...pushCtx(), ref: 'refs/heads/develop' }, { files: [F('docs/dev/x.md')] }, X('true', 'true', 'true'), { desktop_rust: 'true' }),
];
(async () => {
  let bad = 0;
  for (const c of cases) {
    const o = await run(c.ctx, mkGithub(c.o));
    const want = c.want, got = X(o.code, o.ui, o.windows);
    const extra = Object.entries(c.extra || {});
    const ok = got.code === want.code && got.ui === want.ui && got.windows === want.windows && extra.every(([k, v]) => o[k] === v);
    if (!ok) bad++;
    const shown = extra.map(([k]) => ' ' + k + '=' + o[k]).join('');
    const wanted = extra.map(([k, v]) => ' ' + k + '=' + v).join('');
    console.log((ok ? 'ok   ' : 'FAIL ') + c.name + ' -> code=' + got.code + ' ui=' + got.ui + ' windows=' + got.windows + shown + (ok ? '' : '  (want code=' + want.code + ' ui=' + want.ui + ' windows=' + want.windows + wanted + ')'));
  }
  console.log(cases.length - bad + ' of ' + cases.length + ' cases pass');
  process.exit(bad ? 1 : 0);
})();
