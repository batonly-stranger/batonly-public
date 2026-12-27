// Tests for the `report breakage` job script in .github/workflows/runtime-contract.yml: which
// issues it opens or comments on, and their text. It reads the script out of the workflow file
// itself, so it runs against what CI runs, with a stub issues API and a temporary reports folder.
// Run: node scripts/ci/test-report-breakage-script.js (node 20+, no packages).
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');

const yml = fs.readFileSync(path.join(__dirname, '..', '..', '.github', 'workflows', 'runtime-contract.yml'), 'utf8');
const job = yml.indexOf('\n  report:\n');
assert(job > 0, 'no report job in runtime-contract.yml');
const marker = '          script: |\n';
const start = yml.indexOf(marker, job) + marker.length;
const body = [];
for (const l of yml.slice(start).split('\n')) {
  if (l.trim() && !l.startsWith(' '.repeat(12))) break;
  body.push(l.startsWith(' '.repeat(12)) ? l.slice(12) : l);
}
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;

const RUN_URL = 'https://github.com/o/r/actions/runs/1';
const GENERIC = 'Runtime contract: scheduled run failed without a report';
const pinnedTitle = (rt) => `Runtime contract: pinned ${rt} breaks the adapter`;

// A stub of the parts of the API the script uses; it records every write.
function mkGithub(issues, failOn = {}) {
  const calls = [];
  const listForRepo = async () => { throw new Error('call through paginate'); };
  return {
    calls,
    paginate: async (fn, args) => {
      assert.strictEqual(fn, listForRepo);
      assert.deepStrictEqual(args, { owner: 'o', repo: 'r', state: 'open', labels: 'area:runtime', per_page: 100 });
      if (failOn.list) throw new Error('list failed');
      return issues.filter((i) => i.state === 'open' && i.labels.includes('area:runtime'));
    },
    rest: {
      issues: {
        listForRepo,
        createComment: async (a) => {
          if (failOn.comment === a.issue_number) throw new Error('comment failed');
          calls.push({ comment: a.issue_number, body: a.body });
        },
        create: async (a) => {
          if (failOn.create === a.title) throw new Error('create failed');
          calls.push({ create: a.title, labels: a.labels, body: a.body });
          return { data: { number: 900 + calls.length } };
        },
      },
    },
  };
}

// legs: { dirName: { runtime, channel, version, stages } }; null = no reports folder at all.
async function run(legs, issues = [], failOn = {}) {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'report-breakage-'));
  if (legs) {
    fs.mkdirSync(path.join(ws, 'reports'));
    for (const [name, files] of Object.entries(legs)) {
      const d = path.join(ws, 'reports', name);
      fs.mkdirSync(d);
      for (const [f, text] of Object.entries(files)) fs.writeFileSync(path.join(d, f), text);
    }
  }
  const github = mkGithub(issues, failOn);
  const log = { failed: null, errors: [] };
  const core = {
    info: () => {},
    error: (m) => log.errors.push(m),
    setFailed: (m) => { log.failed = m; },
  };
  const saved = { ...process.env };
  Object.assign(process.env, { GITHUB_WORKSPACE: ws, REPORTS_DIR: 'reports', RUN_URL });
  let thrown = null;
  try {
    await new AsyncFunction('require', 'context', 'github', 'core', body.join('\n'))(
      require, { repo: { owner: 'o', repo: 'r' } }, github, core);
  } catch (e) {
    thrown = e;
  } finally {
    process.env = saved;
    fs.rmSync(ws, { recursive: true, force: true });
  }
  return { calls: github.calls, ...log, thrown };
}

const leg = (runtime, channel, stages, version = '1.2.3') => {
  const o = { runtime: `${runtime}\n`, channel: `${channel}\n`, version: `${version}\n` };
  if (stages !== undefined) o['stages.jsonl'] = stages;
  return o;
};
const issue = (number, title, extra = {}) => ({ number, title, state: 'open', labels: ['area:runtime'], ...extra });
const pinnedBody = (rt, version, stageLines) => [
  `The scheduled runtime contract run failed for **${rt}** \`${version}\` (pinned).`,
  '',
  'The pinned version passed when it was pinned: something under it changed (the runner image, a download the install takes unpinned, or this repo\'s test).',
  '',
  `Run: ${RUN_URL}`,
  '',
  'Failed stages:',
  '',
  ...stageLines,
  '',
  'Pinned versions are in `scripts/contract/versions.env`; see docs/dev/connector.md § Runtime contract tests.',
  '',
].join('\n');

const tests = [];
const t = (name, fn) => tests.push({ name, fn });

t('an open breakage issue gets a comment, not a second issue', async () => {
  const stages = '{"stage":"pair","ok":true}\n{"stage":"send","ok":false,"note":"timed out"}\n';
  const r = await run({ 'contract-report-hermes-pinned': leg('hermes', 'pinned', stages) }, [
    issue(10, 'Runtime contract: pinned hermes breaks the adapter (old)'),
    issue(11, pinnedTitle('hermes'), { labels: ['bug'] }), // not area:runtime: not ours
    issue(12, pinnedTitle('hermes'), { state: 'closed' }),
    issue(13, pinnedTitle('hermes')),
    issue(14, pinnedTitle('hermes')),
  ]);
  assert.strictEqual(r.thrown, null);
  assert.strictEqual(r.failed, null);
  assert.deepStrictEqual(r.calls, [{ comment: 13, body: pinnedBody('hermes', '1.2.3', ['- `send`: `timed out`']) }]);
});

t('a pull request with the same title is not an issue', async () => {
  const r = await run({ 'contract-report-openclaw-pinned': leg('openclaw', 'pinned', '') }, [
    issue(20, pinnedTitle('openclaw'), { pull_request: { url: 'x' } }),
  ]);
  assert.deepStrictEqual(r.calls, [{ create: pinnedTitle('openclaw'), labels: ['area:runtime'],
    body: pinnedBody('openclaw', '1.2.3', ['- (no stage report: the install or build failed; see the run)']) }]);
});

t('no open issue: one is opened, labelled area:runtime', async () => {
  const r = await run({ 'contract-report-openclaw-pinned': leg('openclaw', 'pinned', undefined, '2026.11.1') });
  assert.deepStrictEqual(r.calls, [{ create: pinnedTitle('openclaw'), labels: ['area:runtime'],
    body: pinnedBody('openclaw', '2026.11.1', ['- (no stage report: the install or build failed; see the run)']) }]);
});

t('latest legs and unknown runtimes are skipped', async () => {
  const r = await run({
    'contract-report-hermes-latest': leg('hermes', 'latest', '{"stage":"x","ok":false}\n'),
    'contract-report-other-pinned': leg('other', 'pinned', '{"stage":"x","ok":false}\n'),
    'contract-report-empty': {},
  }, [issue(30, GENERIC)]);
  assert.deepStrictEqual(r.calls, []);
  assert.strictEqual(r.failed, null);
});

t('note files are cut to their allowed characters', async () => {
  const r = await run({ 'contract-report-x': { runtime: 'her-mes\n', channel: 'pin ned', version: '1.0`@<b>+rc-1\n' } });
  assert.strictEqual(r.calls.length, 1);
  assert.strictEqual(r.calls[0].create, pinnedTitle('hermes'));
  assert.match(r.calls[0].body, /\*\*hermes\*\* `1\.0b\+rc-1` \(pinned\)/);
});

t('no reports: one generic issue, or a comment on the open one', async () => {
  const text = `The scheduled runtime contract run failed, and no leg left a stage report (a timeout, or a runner that never took the job).\n\nRun: ${RUN_URL}\n`;
  for (const legs of [null, {}, { 'other-folder': leg('hermes', 'pinned') }]) {
    const r = await run(legs);
    assert.deepStrictEqual(r.calls, [{ create: GENERIC, labels: ['area:runtime'], body: text }]);
  }
  const r = await run(null, [issue(40, GENERIC)]);
  assert.deepStrictEqual(r.calls, [{ comment: 40, body: text }]);
});

t('no reports and the search fails: the step fails', async () => {
  const r = await run(null, [], { list: true });
  assert.ok(r.thrown);
  assert.deepStrictEqual(r.calls, []);
});

t('stage lines: sanitised, cut, notes optional, unreadable rest', async () => {
  const long = 'n'.repeat(500);
  const stages = [
    '{"stage":"a`b@c","ok":false,"note":"line1\\nline2\\r@x`"}',
    '{"stage":"' + 's'.repeat(200) + '","ok":false,"note":"' + long + '"}',
    '{"stage":"skipped","ok":null}',
    '{"stage":"nonote","ok":false,"note":null}',
    '{"stage":"falsenote","ok":false,"note":false}',
    '{"stage":"emptynote","ok":false,"note":""}',
    '{"stage":7,"ok":false,"note":{"k":1}}',
    '{"ok":false}',
    'null',
    '',
    '{"stage":"é' + 'e'.repeat(130) + '","ok":false}',
    'not json',
    '{"stage":"after","ok":false}',
  ].join('\n');
  const r = await run({ 'contract-report-hermes-pinned': leg('hermes', 'pinned', stages) });
  assert.deepStrictEqual(r.calls[0].body, pinnedBody('hermes', '1.2.3', [
    '- `a b c`: `line1 line2  x `',
    '- `' + 's'.repeat(120) + '`: `' + 'n'.repeat(400) + '`',
    '- `nonote`',
    '- `falsenote`',
    '- `emptynote`',
    '- `7`: `{"k":1}`',
    '- `null`',
    '- `é' + 'e'.repeat(119) + '`',
    '- (the rest of the stage report could not be read; see the run)',
  ]));
});

t('a report with no failed stage says so', async () => {
  const r = await run({ 'contract-report-hermes-pinned': leg('hermes', 'pinned', '{"stage":"a","ok":true}\n') });
  assert.deepStrictEqual(r.calls[0].body, pinnedBody('hermes', '1.2.3',
    ['- (no stage is marked failed: the test aborted mid-stage or a check after the stages failed; see the run)']));
});

t('one runtime failing to file does not stop the other; the step fails', async () => {
  const r = await run({
    'contract-report-hermes-pinned': leg('hermes', 'pinned', ''),
    'contract-report-openclaw-pinned': leg('openclaw', 'pinned', ''),
  }, [issue(50, pinnedTitle('hermes'))], { comment: 50 });
  assert.strictEqual(r.thrown, null);
  assert.deepStrictEqual(r.calls.map((c) => c.create || c.comment), [pinnedTitle('openclaw')]);
  assert.strictEqual(r.errors.length, 1);
  assert.match(r.errors[0], /pinned hermes/);
  assert.ok(r.failed);
});

(async () => {
  let bad = 0;
  for (const { name, fn } of tests) {
    try {
      await fn();
      console.log(`ok   ${name}`);
    } catch (e) {
      bad += 1;
      console.log(`FAIL ${name}\n${e.stack}`);
    }
  }
  console.log(`${tests.length - bad}/${tests.length} passed`);
  process.exit(bad ? 1 : 0);
})();
