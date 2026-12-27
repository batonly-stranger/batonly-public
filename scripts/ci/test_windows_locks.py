#!/usr/bin/env python3
"""The Windows host locks, read by structure (pwsh and the Windows runners are
not here). Run: python3 -I scripts/ci/test_windows_locks.py

- `hermes (pinned, windows)` in runtime-contract.yml has no job concurrency
  group: one group named after the workflow alone kept one waiting job, so a
  newer push cancelled the older push's waiting job (trains 50, 53 and 54 lost
  the leg). It takes a lock on the machine instead, waiting a bounded time.
- No job-level concurrency group in runtime-contract.yml or ci.yml is one fixed
  name shared by every ref.
"""
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")


def read(name):
    with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as fh:
        return fh.read()


def job_block(text, job):
    m = re.search(r"\n  %s:\n" % re.escape(job), text)
    assert m, job
    n = re.search(r"\n  [A-Za-z0-9_-]+:\n", text[m.end():])
    return text[m.start(): m.end() + (n.start() if n else len(text))]


def jobs(text):
    body = text[text.index("\njobs:\n"):]
    return re.findall(r"\n  ([A-Za-z0-9_-]+):\n", body)


def steps(block):
    """(name, step text) in order; a step's text runs to the next step."""
    starts = [m.start() for m in re.finditer(r"\n      - ", block)]
    out = []
    for i, s in enumerate(starts):
        part = block[s: starts[i + 1] if i + 1 < len(starts) else len(block)]
        m = re.match(r"\n      - (?:name: (.*)|uses: (.*))\n", part)
        out.append(((m.group(1) or m.group(2)).strip() if m else "", part))
    return out


class NoGlobalJobGroup(unittest.TestCase):
    def test_no_fixed_job_group_in_trained_workflows(self):
        for wf in ("runtime-contract.yml", "ci.yml"):
            text = read(wf)
            for job in jobs(text):
                block = job_block(text, job)
                m = re.search(r"\n    concurrency:\n      group: (.*)\n", block)
                if not m:
                    self.assertNotIn("\n    concurrency:", block, f"{wf} {job}: group not read")
                    continue
                group = m.group(1)
                self.assertTrue(
                    "github.ref" in group or "pull_request.number" in group or "run_id" in group,
                    f"{wf} {job}: job group {group!r} is one name for every ref: a newer "
                    "push cancels the older push's waiting job")

    def test_hermes_windows_has_no_group(self):
        text = read("runtime-contract.yml")
        block = job_block(text, "hermes-windows")
        self.assertNotIn("\n    concurrency:", block)
        self.assertNotIn("group: ${{ github.workflow }}-hermes-windows", text)


class HermesLock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.block = job_block(read("runtime-contract.yml"), "hermes-windows")
        cls.steps = steps(cls.block)
        cls.names = [n for n, _ in cls.steps]
        cls.lock = dict(cls.steps)["One hermes run on this machine (lock)"]
        cls.release = dict(cls.steps)["Release the lock"]

    def test_lock_first_release_last(self):
        self.assertEqual(self.names[0], "One hermes run on this machine (lock)")
        self.assertEqual(self.names[-1], "Release the lock")
        # Everything that touches the shared profile or ProgramData is under it.
        for n in ("Private install folder", "Profile before", "Install hermes (pinned)",
                  "Stop leftover runtime processes", "Remove the install folder", "Profile after"):
            self.assertIn(n, self.names)

    def test_exclusive_create(self):
        self.assertIn("[System.IO.FileMode]::CreateNew", self.lock)
        self.assertIn("[System.IO.FileShare]::None", self.lock)
        self.assertIn("'batonly-hermes-windows.lock'", self.lock)
        # Read back, so of two jobs replacing a stale lock at once one waits on.
        self.assertIn("$back -ceq $text", self.lock)

    def test_bounded_wait_with_progress(self):
        wait = int(re.search(r"\$waitMinutes = (\d+)\n", self.lock).group(1))
        # 45 (15 Dec 2026, was 15): above one whole Windows hermes run (17 to
        # 30 minutes; train 126 gave up at 15 while the holder still worked).
        self.assertEqual(wait, 45)
        step_limit = int(re.search(r"\n        timeout-minutes: (\d+)\n", self.lock).group(1))
        self.assertEqual(step_limit, 47)
        self.assertGreater(step_limit, wait)
        # The job's limit (90, was 60) leaves a run that waited the whole
        # wait at least 40 minutes of its own, above the 30 a run takes.
        job_limit = int(re.search(r"\n    timeout-minutes: (\d+)\n", self.block).group(1))
        self.assertEqual(job_limit, 90)
        self.assertGreaterEqual(job_limit - step_limit, 40)
        self.assertIn("$deadline = $start.AddMinutes($waitMinutes)", self.lock)
        self.assertIn("$nextLog = $now.AddSeconds(30)", self.lock)
        self.assertIn("Write-Host \"waiting for the lock", self.lock)
        self.assertIn("for the whole $waitMinutes minute wait", self.lock)
        # The only loop is bounded by the deadline: every way round either
        # takes the lock or passes the deadline check.
        self.assertEqual(self.lock.count("while ("), 1)
        self.assertNotIn("continue", self.lock)
        self.assertIn("-ge $deadline) {\n              Fail", self.lock)

    def test_stale_rules(self):
        stale = int(re.search(r"\$staleMinutes = (\d+)\n", self.lock).group(1))
        job_limit = int(re.search(r"\n    timeout-minutes: (\d+)\n", self.block).group(1))
        # Above the job's limit: after a timeout its clean-up steps still
        # run under the lock, with the worker alive.
        self.assertGreaterEqual(stale, job_limit + 30)
        self.assertEqual(stale, 120)
        # Held only while the worker named in the lock still runs and started
        # no later than the lock's time.
        self.assertIn("'Runner.Worker.exe'", self.lock)
        self.assertIn("$alive = ($proc.StartTime.ToUniversalTime() -le $when)", self.lock)
        # A pid reused by another program (not a runner worker) is a gone
        # holder, before the start time is even read.
        # An empty or unreadable name proves nothing: still held.
        self.assertIn("if ($proc) { try { $procName = \"$($proc.ProcessName)\" } catch { $procName = '' } }\n"
                      "                if ($procName -ne '' -and $procName -ine 'Runner.Worker') {\n"
                      "                  # The lock always names a runner worker", self.lock)
        self.assertLess(self.lock.index("-ine 'Runner.Worker'"), self.lock.index("$proc.StartTime"))
        self.assertIn("$alive = $false", self.lock)
        self.assertIn("if ($alive -and -not $old) {", self.lock)
        # Replaced only while it is still the lock judged stale.
        self.assertIn("[System.IO.File]::ReadAllText($lock) -ceq $rec['raw']", self.lock)
        self.assertIn("[System.IO.File]::GetLastWriteTimeUtc($lock) -eq $fileTime", self.lock)

    def test_release_only_ours(self):
        self.assertIn("if: always() && env.BC_HERMES_LOCK == 'held'", self.release)
        self.assertIn('"BC_HERMES_LOCK=held"', self.lock)
        self.assertIn("'batonly-hermes-windows.lock'", self.release)
        self.assertIn("run=${env:GITHUB_RUN_ID}`nattempt=${env:GITHUB_RUN_ATTEMPT}`nrunner=$runner`n", self.release)
        self.assertIn(".StartsWith($ours, [System.StringComparison]::Ordinal)", self.release)
        # The lock text starts with the same three lines.
        self.assertIn('$mine = "run=${env:GITHUB_RUN_ID}`nattempt=${env:GITHUB_RUN_ATTEMPT}`nrunner=$runner`npid=$holderPid`n"', self.lock)
        self.assertIn('$text = "$($mine)utc=', self.lock)

    def test_other_lock_file(self):
        # The msb live job's lock lives with that job, in the ops repository.
        self.assertNotIn("batonly-msb-live.lock", self.block)


if __name__ == "__main__":
    unittest.main()
