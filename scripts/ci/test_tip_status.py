#!/usr/bin/env python3
"""Tests for scripts/ci/tip-status.py's verdict (no network).

Run: python3 -I scripts/ci/test_tip_status.py (standard library only).
"""
import importlib.util
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("tip_status", os.path.join(HERE, "tip-status.py"))
ts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ts)

TIP = "a" * 40
OLD = "b" * 40
OLDER = "c" * 40


def run(sha, status="completed", conclusion="success", job=True, run_status=None, run_conclusion=None):
    if run_status is None:
        run_status = "completed" if status == "completed" else "in_progress"
    if run_conclusion is None and run_status == "completed":
        run_conclusion = conclusion if conclusion in ("success", "cancelled") else "failure"
    return {"sha": sha, "url": f"https://example.invalid/{sha[:4]}", "status": run_status,
            "conclusion": run_conclusion,
            "job": {"name": ts.JOB, "status": status, "conclusion": conclusion} if job else None}


class Verdict(unittest.TestCase):
    def test_green_on_the_tip(self):
        code, line = ts.verdict(TIP, [run(TIP)])
        self.assertEqual(code, 0)
        self.assertTrue(line.startswith("GREEN"), line)

    def test_red_on_the_tip(self):
        for c in ("failure", "timed_out"):
            code, line = ts.verdict(TIP, [run(TIP, conclusion=c)])
            self.assertEqual(code, 1)
            self.assertIn(c, line)

    def test_red_older_run_blocks_while_the_tip_runs(self):
        code, line = ts.verdict(TIP, [run(TIP, status="in_progress", conclusion=None), run(OLD, conclusion="failure")])
        self.assertEqual(code, 1)
        self.assertIn("the tip is " + TIP[:12], line)

    def test_green_older_run_while_the_tip_runs_is_pending(self):
        code, line = ts.verdict(TIP, [run(TIP, status="queued", conclusion=None), run(OLD)])
        self.assertEqual(code, 2)
        self.assertIn("queued or running", line)
        self.assertIn(OLD[:12], line)

    def test_a_timed_out_leg_is_red(self):
        # GitHub reports a job killed by its time limit as cancelled; the run is not.
        code, line = ts.verdict(TIP, [run(TIP, conclusion="cancelled", run_conclusion="failure")])
        self.assertEqual(code, 1)
        self.assertIn("timed_out", line)

    def test_a_finished_tip_run_without_the_leg_is_no_result(self):
        code, line = ts.verdict(TIP, [run(TIP, job=False, run_status="completed", run_conclusion="failure"), run(OLD)])
        self.assertEqual(code, 4)
        self.assertIn("re-run", line)
        # Still queued (jobs not created yet): pending, not no result.
        code, _ = ts.verdict(TIP, [run(TIP, job=False, run_status="queued", run_conclusion=None), run(OLD)])
        self.assertEqual(code, 2)

    def test_cancelled_and_replaced_runs_are_passed_over(self):
        runs = [run(TIP, conclusion="cancelled"), run(OLD, job=False, run_conclusion="cancelled"),
                run(OLDER, conclusion="failure")]
        code, _ = ts.verdict(TIP, runs)
        self.assertEqual(code, 1)
        code, _ = ts.verdict(TIP, [run(TIP, conclusion="skipped"), run(OLD)])
        self.assertEqual(code, 2)

    def test_tip_without_a_run_is_pending(self):
        code, line = ts.verdict(TIP, [run(OLD)])
        self.assertEqual(code, 2)
        self.assertIn("not started", line)

    def test_nothing_finished_is_pending(self):
        code, line = ts.verdict(TIP, [])
        self.assertEqual(code, 2)
        self.assertIn("no finished run", line)

    def test_intel_job_by_exact_name(self):
        jobs = [{"name": "clippy + test (macos-arm64)"}, {"name": "clippy + test (macos-x64)", "status": "completed"}]
        self.assertEqual(ts.intel_job(jobs)["name"], ts.JOB)
        self.assertIsNone(ts.intel_job([{"name": "clippy + test (macos-x64) extra"}, "junk"]))


def wrun(sha, conclusion="success", changes="success", **kw):
    """A run with the Windows leg (and a `changes` job), as verdict_for reads it."""
    status = "completed" if conclusion else "in_progress"
    jobs = [{"name": "changes", "status": "completed", "conclusion": changes},
            {"name": ts.WINDOWS_JOB, "status": status, "conclusion": conclusion}]
    r = {"sha": sha, "url": f"https://example.invalid/{sha[:4]}", "status": "completed",
         "conclusion": "success", "jobs": jobs}
    r.update(kw)
    return r


class WindowsLeg(unittest.TestCase):
    def v(self, runs):
        return ts.verdict_for(TIP, runs, ts.WINDOWS_JOB, True)

    def test_windows_job_by_exact_name(self):
        jobs = [{"name": "clippy (windows-latest, quick)"}, {"name": ts.WINDOWS_JOB, "status": "completed"}]
        self.assertEqual(ts.windows_job(jobs)["name"], ts.WINDOWS_JOB)
        self.assertIsNone(ts.windows_job([{"name": "clippy (windows-latest, quick)"}, {"name": ts.WINDOWS_JOB + " x"}, "junk"]))
        self.assertEqual(ts.WINDOWS_JOB, "clippy + test (windows-latest)")

    def test_green_red_and_pending(self):
        code, line = self.v([wrun(TIP)])
        self.assertEqual(code, 0)
        self.assertIn(ts.WINDOWS_JOB, line)
        self.assertEqual(self.v([wrun(TIP, "failure")])[0], 1)
        self.assertEqual(self.v([wrun(TIP, None), wrun(OLD, "failure")])[0], 1)
        self.assertEqual(self.v([wrun(TIP, None), wrun(OLD)])[0], 2)

    def test_skipped_on_the_tip_is_not_due(self):
        code, line = self.v([wrun(TIP, "skipped"), wrun(OLD)])
        self.assertEqual(code, 0)
        self.assertTrue(line.startswith("NOT DUE"), line)
        self.assertEqual(self.v([wrun(TIP, "skipped")])[0], 0)

    def test_skipped_tip_does_not_hide_an_earlier_red(self):
        code, line = self.v([wrun(TIP, "skipped"), wrun(OLD, "failure")])
        self.assertEqual(code, 1)
        self.assertIn("RED", line)
        # A cancelled tip run whose job shows skipped says nothing.
        code, _ = self.v([dict(wrun(TIP, "skipped"), conclusion="cancelled"), wrun(OLD, "failure")])
        self.assertEqual(code, 1)

    def test_skipped_because_changes_failed_is_no_result(self):
        self.assertEqual(self.v([wrun(TIP, "skipped", changes="failure"), wrun(OLD)])[0], 4)

    def test_intel_leg_still_passes_a_skip_over(self):
        # skip_ok is off for the Intel leg: a skip there is passed over, as before.
        code, _ = ts.verdict(TIP, [run(TIP, conclusion="skipped"), run(OLD)])
        self.assertEqual(code, 2)

    def test_legs_are_checked_independently(self):
        runs = [dict(wrun(TIP), jobs=[{"name": "changes", "status": "completed", "conclusion": "success"},
                                      {"name": ts.JOB, "status": "completed", "conclusion": "success"},
                                      {"name": ts.WINDOWS_JOB, "status": "completed", "conclusion": "failure"}])]
        self.assertEqual(ts.verdict_for(TIP, runs, ts.JOB, False)[0], 0)
        self.assertEqual(ts.verdict_for(TIP, runs, ts.WINDOWS_JOB, True)[0], 1)

    def test_worst_code_wins(self):
        self.assertEqual(ts.worst([0, 0]), 0)
        self.assertEqual(ts.worst([0, 2]), 2)
        self.assertEqual(ts.worst([2, 4]), 4)
        self.assertEqual(ts.worst([4, 1]), 1)
        self.assertEqual(ts.worst([1, 3]), 3)
        self.assertEqual([name for name, _ in ts.LEGS],
                         [ts.JOB, ts.WINDOWS_JOB, ts.LINUX_JOB, ts.MACOS_ARM_JOB, ts.UI_JOB, ts.GATE_JOB])
        self.assertEqual(dict(ts.LEGS)[ts.WINDOWS_JOB], True)
        self.assertEqual([n for n, skip in ts.LEGS if skip], [ts.WINDOWS_JOB, ts.UI_JOB])

    def test_each_new_leg_by_exact_name(self):
        for name in (ts.LINUX_JOB, ts.MACOS_ARM_JOB, ts.UI_JOB, ts.GATE_JOB):
            jobs = [{"name": name + " extra"}, {"name": name, "status": "completed", "conclusion": "failure"}, "junk"]
            runs = [dict(wrun(TIP), jobs=jobs)]
            self.assertEqual(ts.verdict_for(TIP, runs, name, False)[0], 1, name)
        self.assertEqual(ts.LINUX_JOB, "clippy + test (ubuntu-latest)")
        self.assertEqual(ts.MACOS_ARM_JOB, "clippy + test (macos-arm64)")
        self.assertEqual(ts.GATE_JOB, "merge gate")

    def test_desktop_ui_skipped_on_the_tip_is_not_due_but_red_stays_red(self):
        def r(sha, ui, changes="success"):
            jobs = [{"name": "changes", "status": "completed", "conclusion": changes},
                    {"name": ts.UI_JOB, "status": "completed", "conclusion": ui}]
            return dict(wrun(sha), jobs=jobs)
        # A docs-only tip skips it: not due, unless an earlier tip's run failed.
        self.assertEqual(ts.verdict_for(TIP, [r(TIP, "skipped"), r(OLD, "success")], ts.UI_JOB, True)[0], 0)
        self.assertEqual(ts.verdict_for(TIP, [r(TIP, "skipped"), r(OLD, "failure")], ts.UI_JOB, True)[0], 1)
        self.assertEqual(ts.verdict_for(TIP, [r(TIP, "skipped", changes="failure")], ts.UI_JOB, True)[0], 4)
        self.assertEqual(ts.UI_JOB, "desktop UI")

    def test_a_red_gate_on_the_tip_is_red(self):
        jobs = [{"name": "changes", "status": "completed", "conclusion": "success"},
                {"name": ts.GATE_JOB, "status": "completed", "conclusion": "failure"}]
        self.assertEqual(ts.verdict_for(TIP, [dict(wrun(TIP), jobs=jobs)], ts.GATE_JOB, False)[0], 1)



def crun(sha, legs, status="completed", conclusion="success"):
    """A run with `changes` and the given {leg name: job conclusion} (None: still running)."""
    jobs = [{"name": "changes", "status": "completed", "conclusion": "success"}]
    for name, c in legs.items():
        jobs.append({"name": name, "status": "completed" if c else "in_progress", "conclusion": c})
    return {"sha": sha, "url": f"https://example.invalid/{sha[:4]}", "status": status,
            "conclusion": conclusion if status == "completed" else None, "jobs": jobs}


class CancelledTipRuns(unittest.TestCase):
    """A newer push to a phase branch cancels the older tip's running run (ci.yml
    `concurrency`, 15 Dec 2026): that run is never RED."""

    # What GitHub showed on cancelled runs: the `if: always()` summary jobs fail.
    SUMMARY_FAILED = {ts.GATE_JOB: "failure", ts.LINUX_JOB: "failure", ts.JOB: "cancelled",
                      ts.MACOS_ARM_JOB: "cancelled", ts.WINDOWS_JOB: "cancelled", ts.UI_JOB: "cancelled"}

    def legs(self, runs):
        return {leg: ts.verdict_for(TIP, runs, leg, skip) for leg, skip in ts.LEGS}

    def test_a_cancelled_older_tip_is_pending_while_the_tip_runs(self):
        runs = [crun(TIP, {leg: None for leg, _ in ts.LEGS}, status="in_progress"),
                crun(OLD, self.SUMMARY_FAILED, conclusion="cancelled")]
        for leg, (code, line) in self.legs(runs).items():
            self.assertEqual(code, 2, f"{leg}: {line}")
        self.assertEqual(ts.worst([c for c, _ in self.legs(runs).values()]), 2)

    def test_the_last_tip_decides_once_it_finishes(self):
        green = {leg: "success" for leg, _ in ts.LEGS}
        runs = [crun(TIP, green), crun(OLD, self.SUMMARY_FAILED, conclusion="cancelled")]
        self.assertEqual({c for c, _ in self.legs(runs).values()}, {0})
        red = dict(green, **{ts.JOB: "failure"})
        runs = [crun(TIP, red), crun(OLD, self.SUMMARY_FAILED, conclusion="cancelled")]
        self.assertEqual(self.legs(runs)[ts.JOB][0], 1)

    def test_an_older_run_being_cancelled_is_passed_over(self):
        # Its summary jobs have failed, the run has not completed yet.
        runs = [crun(TIP, {leg: None for leg, _ in ts.LEGS}, status="in_progress"),
                crun(OLD, self.SUMMARY_FAILED, status="in_progress")]
        self.assertEqual({c for c, _ in self.legs(runs).values()}, {2})
        # Not yet listed newer run: still not RED.
        self.assertEqual({c for c, _ in self.legs([crun(OLD, self.SUMMARY_FAILED, status="in_progress")]).values()}, {2})

    def test_a_cancelled_run_does_not_hide_an_earlier_finished_red(self):
        runs = [crun(TIP, {leg: None for leg, _ in ts.LEGS}, status="in_progress"),
                crun(OLD, self.SUMMARY_FAILED, conclusion="cancelled"),
                crun(OLDER, {ts.JOB: "failure"}, conclusion="failure")]
        self.assertEqual(self.legs(runs)[ts.JOB][0], 1)

    def test_a_leg_that_failed_before_the_cancel_still_counts(self):
        # The older tip's Windows leg failed, then the run was cancelled; the
        # tip skipped the leg as not due: still RED, not NOT DUE.
        failed = dict(self.SUMMARY_FAILED, **{ts.WINDOWS_JOB: "failure"})
        green = {leg: "success" for leg, _ in ts.LEGS}
        for state in ({"conclusion": "cancelled"}, {"status": "in_progress"}):
            runs = [crun(TIP, dict(green, **{ts.WINDOWS_JOB: "skipped"})), crun(OLD, failed, **state)]
            code, line = self.legs(runs)[ts.WINDOWS_JOB]
            self.assertEqual(code, 1, line)
            self.assertEqual({self.legs(runs)[leg][0] for leg in ts.ALWAYS_JOBS}, {0})

    def test_always_jobs_are_the_summary_legs(self):
        self.assertEqual(set(ts.ALWAYS_JOBS), {"merge gate", "clippy + test (ubuntu-latest)"})
        self.assertTrue(set(ts.ALWAYS_JOBS) <= {leg for leg, _ in ts.LEGS})
        # They are exactly the legs that ci.yml runs with a job-level `if: always()`.
        with open(os.path.join(HERE, "..", "..", ".github", "workflows", "ci.yml"), encoding="utf-8") as fh:
            jobs = fh.read().split("\njobs:\n", 1)[1]
        always = set()
        for block in re.split(r"\n(?=  [a-z0-9-]+:\n)", jobs):
            name = re.search(r"\n    name: (.+)\n", block)
            if name and re.search(r"\n    if: always\(\)\n", block):
                always.add(name.group(1))
        self.assertEqual(always & {leg for leg, _ in ts.LEGS}, set(ts.ALWAYS_JOBS))

    def test_the_tips_own_failed_gate_is_still_red(self):
        # A run that was not cancelled: its failed gate is a verdict.
        runs = [crun(TIP, dict({leg: "success" for leg, _ in ts.LEGS}, **{ts.GATE_JOB: "failure"}),
                     conclusion="failure")]
        self.assertEqual(self.legs(runs)[ts.GATE_JOB][0], 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
