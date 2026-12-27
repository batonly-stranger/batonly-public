#!/usr/bin/env python3
"""Tests for tree-proven.py and the ci.yml job `tree-proven` with the two Windows
legs that read it. Run: python3 -I scripts/ci/test_tree_proven.py (standard
library only, no network).

Part one feeds the script fixture API answers (same tree, different tree, an
API error, an empty list, a run that is not a success, a train whose Windows
leg was skipped, a partial job list). Part two reads ci.yml: the job runs only
on a push to a phase branch, has only actions: read and contents: read, and
only check-hosted and its two parts carry the fail-open skip condition.
The merge gate's handling of the skip is in test_merge_gate.py.
"""
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
WORKFLOW = os.path.normpath(os.path.join(HERE, "..", "..", ".github", "workflows", "ci.yml"))
spec = importlib.util.spec_from_file_location("tree_proven", os.path.join(HERE, "tree-proven.py"))
tp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tp)

REPO = "sammyhuang/batonly"
SHA = "a" * 40
TREE = "1" * 40
OTHER_TREE = "2" * 40


def train_run(run_id, tree=TREE, branch="merge-train/40", conclusion="success", status="completed",
              event="push", head_sha="b" * 40, repo=REPO):
    return {"id": run_id, "head_branch": branch, "event": event, "status": status,
            "conclusion": conclusion, "head_sha": head_sha,
            "head_repository": {"full_name": repo}, "head_commit": {"id": head_sha, "tree_id": tree}}


def jobs(full="success", extra=0, total=None):
    j = [{"name": "changes", "status": "completed", "conclusion": "success"},
         {"name": tp.WINDOWS_FULL, "status": "completed", "conclusion": full},
         {"name": "merge gate", "status": "completed", "conclusion": "success"}]
    j += [{"name": f"job {i}", "status": "completed", "conclusion": "success"} for i in range(extra)]
    return {"total_count": len(j) if total is None else total, "jobs": j}


def fake_api(runs, job_lists=None, tree=TREE, fail=None):
    """An `api(path)` over fixture answers; `fail` names a path part that raises."""
    calls = []

    def api(path):
        calls.append(path)
        if fail and fail in path:
            raise urllib.error.URLError("502 Bad Gateway on " + path)
        if path == f"repos/{REPO}/git/commits/{SHA}":
            return {"sha": SHA, "tree": {"sha": tree}}
        if path.startswith(f"repos/{REPO}/actions/workflows/ci.yml/runs?"):
            assert "event=push" in path and "status=success" in path and "per_page=100" in path, path
            return {"total_count": len(runs), "workflow_runs": runs}
        m = re.match(rf"repos/{REPO}/actions/runs/(\d+)/jobs\?filter=latest&per_page=100$", path)
        if m:
            return (job_lists or {}).get(int(m.group(1)), jobs())
        raise AssertionError("unexpected API path " + path)
    api.calls = calls
    return api


class Lookup(unittest.TestCase):
    def check(self, api, want_skip, want_run=None, reason=None):
        skip, run_id, _tree, why = tp.lookup(api, REPO, SHA)
        self.assertEqual(skip, want_skip, why)
        self.assertEqual(run_id, want_run, why)
        if reason:
            self.assertIn(reason, why)
        return why

    def test_same_tree_found(self):
        self.check(fake_api([train_run(7)]), True, 7, "already passed on run 7")

    def test_newest_match_wins(self):
        self.check(fake_api([train_run(9), train_run(8)]), True, 9)

    def test_different_tree(self):
        self.check(fake_api([train_run(7, tree=OTHER_TREE)]), False, None, "has tree")

    def test_api_error_on_each_call(self):
        for part in ("git/commits", "workflows/ci.yml/runs", "/jobs"):
            self.check(fake_api([train_run(7)], fail=part), False, None, "lookup failed")

    def test_empty_list(self):
        self.check(fake_api([]), False, None, "no successful merge-train/")

    def test_no_train_among_the_runs(self):
        self.check(fake_api([train_run(7, branch="feature/phase2d-pass-a-card"),
                             train_run(6, branch="develop")]), False, None, "no successful merge-train/")

    def test_a_run_that_is_not_a_success(self):
        for kw in ({"conclusion": "failure"}, {"conclusion": "cancelled"}, {"conclusion": None},
                   {"status": "in_progress"}, {"event": "pull_request"}, {"repo": "fork/batonly"}):
            self.check(fake_api([train_run(7, **kw)]), False, None)

    def test_the_same_commit_is_not_proof(self):
        self.check(fake_api([train_run(7, head_sha=SHA)]), False, None)

    def test_train_whose_windows_leg_was_skipped(self):
        for full in ("skipped", "failure", "cancelled", None):
            self.check(fake_api([train_run(7)], {7: jobs(full=full)}), False, None, "did not pass")

    def test_an_older_proven_run_after_an_unproven_one(self):
        api = fake_api([train_run(9), train_run(8)], {9: jobs(full="skipped")})
        self.check(api, True, 8)

    def test_a_partial_job_list_is_not_proof(self):
        self.check(fake_api([train_run(7)], {7: jobs(total=150)}), False, None, "read 3 of 150")

    def test_missing_or_odd_fields(self):
        self.check(fake_api([train_run(7)], tree=None), False, None, "lookup failed")
        self.check(fake_api([train_run(7)], tree="not-a-sha"), False, None, "lookup failed")
        bad = train_run(7)
        bad["head_commit"] = None
        self.check(fake_api([bad]), False, None)
        for odd in ({"id": "7"}, {"id": True}, {"id": -1}):
            r = train_run(7)
            r.update(odd)
            self.check(fake_api([r]), False, None)
        self.check(fake_api([train_run(7)], {7: {"jobs": None}}), False, None, "lookup failed")

    def test_bad_inputs(self):
        api = fake_api([train_run(7)])
        self.assertFalse(tp.lookup(api, "not a repo", SHA)[0])
        self.assertFalse(tp.lookup(api, REPO, "HEAD")[0])
        self.assertEqual(api.calls, [])

    def test_only_the_30_newest_trains(self):
        runs = [train_run(100 + i, tree=OTHER_TREE) for i in range(30)] + [train_run(7)]
        api = fake_api(runs)
        self.check(api, False, None, "of the last 30")
        self.assertFalse(any("/jobs" in c for c in api.calls))

    def test_run_url_is_built_from_checked_parts(self):
        self.assertEqual(tp.run_url("https://github.com", REPO, 7), "https://github.com/sammyhuang/batonly/actions/runs/7")
        for server, repo, rid in (("https://github.com", REPO, "7"), ("javascript:x", REPO, 7),
                                  ("https://github.com", "a/b`c", 7), ("https://github.com", REPO, 0)):
            self.assertEqual(tp.run_url(server, repo, rid), "")


def read(path):
    if not os.path.exists(path):
        return ""
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class Main(unittest.TestCase):
    """The script as CI runs it: outputs and summary, and fail-open without a token."""

    def run_main(self, env):
        with tempfile.TemporaryDirectory() as tmp:
            out, summ = os.path.join(tmp, "out"), os.path.join(tmp, "sum")
            full = {"PATH": os.environ.get("PATH", ""), "GITHUB_OUTPUT": out, "GITHUB_STEP_SUMMARY": summ,
                    "GITHUB_REPOSITORY": REPO, "GITHUB_SHA": SHA,
                    # Nothing listens here: every request fails at once.
                    "GITHUB_API_URL": "https://127.0.0.1"}
            full.update(env)
            p = subprocess.run([sys.executable, "-I", os.path.join(HERE, "tree-proven.py")],
                               env=full, capture_output=True, text=True, timeout=60)
            return p, read(out), read(summ)

    def test_no_token_runs_the_legs(self):
        p, out, summary = self.run_main({})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(out, "skip_windows=false\nrun_url=\n")
        self.assertIn("Windows legs run", summary)

    def test_unreachable_api_runs_the_legs(self):
        p, out, summary = self.run_main({"GH_TOKEN": "x"})
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(out, "skip_windows=false\nrun_url=\n")
        self.assertIn("lookup failed", summary)


def job_block(text, job):
    start = text.index(f"\n  {job}:\n")
    nxt = re.search(r"\n  [a-z0-9-]+:\n", text[start + 1:])
    return text[start:start + 1 + nxt.start()] if nxt else text[start:]


def squash(s):
    return " ".join(s.split())


def job_if(block):
    m = re.search(r"\n    if: >-\n((?:      .*\n)+)", block)
    if m:
        return squash(m.group(1))
    m = re.search(r"\n    if: (.*)\n", block)
    return squash(m.group(1)) if m else ""


SKIP_COND = "(needs.tree-proven.result != 'success' || needs.tree-proven.outputs.skip_windows != 'true')"
# The full Windows leg runs as two parts (check-hosted-1, -2, 16 Dec 2026) with
# the old job's `if`; check-hosted is their build-free summary, the same `if`.
LEGS = ("check-hosted", "check-hosted-1", "check-hosted-2")


class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(WORKFLOW, encoding="utf-8") as fh:
            cls.text = fh.read()
        cls.jobs = re.findall(r"\n  ([a-z0-9-]+):\n", cls.text.split("\njobs:\n", 1)[1])
        cls.block = job_block(cls.text, "tree-proven").split("\n\n", 1)[0]

    def test_first_job(self):
        self.assertEqual(self.jobs[0], "tree-proven")
        self.assertIn("\n    name: tree proven on a train\n", self.block)
        self.assertNotIn("\n    needs:", self.block)
        self.assertIn("\n    timeout-minutes: 5\n", self.block)

    def test_only_on_a_push_to_a_phase_branch(self):
        self.assertEqual(job_if(self.block),
                         "github.event_name == 'push' && startsWith(github.ref, 'refs/heads/feature/phase')")
        for bad in ("pull_request", "merge-train", "workflow_dispatch", "||", "always()"):
            self.assertNotIn(bad, job_if(self.block))

    def test_permissions_are_actions_and_contents_read_only(self):
        m = re.search(r"\n    permissions:\n((?:      .*\n)+)", self.block)
        self.assertIsNotNone(m)
        self.assertEqual(sorted(m.group(1).split("\n")[:-1]), ["      actions: read", "      contents: read"])

    def test_no_secret_no_variable_but_the_runner(self):
        self.assertNotIn("secrets.", self.block)
        self.assertNotIn("vars.", self.block)
        self.assertIn("GH_TOKEN: ${{ github.token }}", self.block)
        self.assertNotIn("github.event.", self.block.split("\n    steps:", 1)[1])
        # Pinned by a full sha, like every other action in the workflow; credentials not kept.
        uses = re.findall(r"uses: (\S+)", self.block)
        self.assertEqual(len(uses), 1)
        self.assertRegex(uses[0], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertIn("persist-credentials: false", self.block)

    def test_fail_open_output(self):
        self.assertIn("skip_windows: ${{ steps.lookup.outputs.skip_windows == 'true' && 'true' || 'false' }}", self.block)
        self.assertIn("continue-on-error: true", self.block)
        self.assertIn('python3 -I scripts/ci/tree-proven.py || echo "skip_windows=false" >> "$GITHUB_OUTPUT"', self.block)

    def test_the_two_windows_legs_keep_the_fail_open_condition(self):
        for job in LEGS:
            block = job_block(self.text, job)
            cond = job_if(block)
            self.assertTrue(cond.rstrip(" }").endswith(SKIP_COND), f"{job}: {cond}")
            # A skipped or failed tree-proven must never skip the leg: no plain success().
            self.assertIn("!cancelled() && needs.changes.result == 'success'", cond, job)
            self.assertNotIn("always()", cond, job)
            want = ("\n    needs: [changes, tree-proven, check-hosted-1, check-hosted-2]\n" if job == "check-hosted"
                    else "\n    needs: [changes, tree-proven]\n")
            self.assertIn(want, block, job)

    def test_check_hosted_keeps_its_old_condition_whole(self):
        cond = job_if(job_block(self.text, "check-hosted"))
        # The two parts and their summary carry the very same condition.
        for part in ("check-hosted-1", "check-hosted-2"):
            self.assertEqual(job_if(job_block(self.text, part)), cond, part)
        old = ("(github.event_name == 'push' && (github.ref == 'refs/heads/develop' || github.ref == 'refs/heads/main' "
               "|| needs.changes.outputs.windows == 'true')) "
               "|| github.event_name == 'workflow_dispatch' || github.base_ref == 'develop' || github.base_ref == 'main' "
               "|| startsWith(github.base_ref, 'release/')")
        # In parentheses, so the new && applies to every arm.
        self.assertTrue(cond.startswith("${{ ((" + old[1:] + ")"), cond)

    def test_no_other_job_reads_it(self):
        readers = {job for job in self.jobs if job != "tree-proven"
                   and re.search(r"needs\.tree-proven\b|- tree-proven\n|\[changes, tree-proven[\],]", job_block(self.text, job))}
        self.assertEqual(readers, set(LEGS) | {"merge-gate"})
        for job in self.jobs:
            if job not in LEGS:
                self.assertNotIn("skip_windows != 'true'", job_if(job_block(self.text, job)) if job != "merge-gate" else "", job)

    def test_the_gate_needs_it(self):
        needs_list = re.search(r"\n  merge-gate:\n    name: merge gate\n    needs:\n((?:      - .*\n)+)", self.text).group(1)
        self.assertIn("      - tree-proven\n", needs_list)


if __name__ == "__main__":
    unittest.main(verbosity=1)
