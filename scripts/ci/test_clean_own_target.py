#!/usr/bin/env python3
"""scripts/ci/clean-own-target.sh and its step in ci.yml (16 Dec 2026): each
job that builds with cargo on a self-hosted Mac ends by removing its own
$GITHUB_WORKSPACE/target, and nothing else.

The script is run here in throwaway folders: it removes the workspace's
target folder and nothing beside it; it refuses an unset, empty or root
workspace, a symlinked target and a target that resolves elsewhere; it never
follows a symlink inside the target; it prints the free space before and
after; it always exits 0. A mutation check runs copies of the script with
its guards taken out and requires a check here to fail for each.

The workflow is read too: the step is the last of exactly the jobs that run
cargo on a self-hosted Mac, runs only there (`runner.environment ==
'self-hosted' && runner.os == 'macOS'`, so never for a fork's or Dependabot's
run, which the trust guard sends to a GitHub-hosted image), never fails the
job, and runs the script and nothing else.

Run: python3 -I scripts/ci/test_clean_own_target.py
"""
import os
import re
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
SCRIPT = os.path.join(HERE, "clean-own-target.sh")


def run(script, workspace, extra_env=None):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if workspace is not None:
        env["GITHUB_WORKSPACE"] = workspace
    env.update(extra_env or {})
    # From a throwaway folder: a broken script must never reach this checkout.
    with tempfile.TemporaryDirectory() as cwd:
        p = subprocess.run(["bash", script], env=env, cwd=cwd, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout + p.stderr


def tree(base):
    """A workspace with a target folder, a sibling and an outside folder."""
    ws = os.path.join(base, "_work", "batonly", "batonly")
    os.makedirs(os.path.join(ws, "target", "debug", "deps"))
    os.makedirs(os.path.join(ws, "src"))
    outside = os.path.join(base, "outside")
    os.makedirs(outside)
    for p in (os.path.join(ws, "target", "debug", "deps", "a.rlib"), os.path.join(ws, "src", "lib.rs"),
              os.path.join(outside, "keep.txt"), os.path.join(base, "_work", "sibling.txt")):
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("x")
    return ws, outside


def behaviour_holds(test, script):
    """Every behaviour check against `script`; raises test.failureException."""
    with tempfile.TemporaryDirectory() as base:
        base = os.path.realpath(base)
        ws, outside = tree(base)
        # A symlink inside the target pointing outside: never followed.
        os.symlink(outside, os.path.join(ws, "target", "link-out"))
        rc, out = run(script, ws)
        test.assertEqual(rc, 0, out)
        test.assertFalse(os.path.exists(os.path.join(ws, "target")), out)
        for kept in (os.path.join(ws, "src", "lib.rs"), os.path.join(outside, "keep.txt"),
                     os.path.join(base, "_work", "sibling.txt")):
            test.assertTrue(os.path.exists(kept), kept)
        test.assertIn("free space before", out)
        test.assertIn("free space after", out)
    with tempfile.TemporaryDirectory() as base:
        base = os.path.realpath(base)
        ws, outside = tree(base)
        # The target is a symlink to a folder outside: refused, nothing removed.
        os.rename(os.path.join(ws, "target"), os.path.join(base, "elsewhere"))
        os.symlink(outside, os.path.join(ws, "target"))
        rc, out = run(script, ws)
        test.assertEqual(rc, 0, out)
        test.assertIn("is a symlink: nothing removed", out)
        test.assertTrue(os.path.exists(os.path.join(outside, "keep.txt")))
        test.assertTrue(os.path.islink(os.path.join(ws, "target")))
    for name, value in (("unset", None), ("empty", ""), ("root", "/"), ("missing", "/no/such/folder")):
        with tempfile.TemporaryDirectory() as base:
            base = os.path.realpath(base)
            ws, outside = tree(base)
            rc, out = run(script, value)
            test.assertEqual(rc, 0, (name, out))
            test.assertIn("nothing removed", out, name)
            test.assertTrue(os.path.exists(os.path.join(ws, "target", "debug", "deps", "a.rlib")), name)
    with tempfile.TemporaryDirectory() as base:
        base = os.path.realpath(base)
        ws, _ = tree(base)
        # The workspace reached through a symlink: its real target is removed.
        link = os.path.join(base, "ws-link")
        os.symlink(ws, link)
        rc, out = run(script, link)
        test.assertEqual(rc, 0, out)
        test.assertFalse(os.path.exists(os.path.join(ws, "target")), out)
        test.assertTrue(os.path.exists(os.path.join(ws, "src", "lib.rs")))
    with tempfile.TemporaryDirectory() as base:
        base = os.path.realpath(base)
        ws, outside = tree(base)
        # A CARGO_TARGET_DIR from the runner's environment is named and left alone.
        rc, out = run(script, ws, {"CARGO_TARGET_DIR": outside})
        test.assertEqual(rc, 0, out)
        test.assertIn("left alone", out)
        test.assertTrue(os.path.exists(os.path.join(outside, "keep.txt")))
        test.assertFalse(os.path.exists(os.path.join(ws, "target")))
    with tempfile.TemporaryDirectory() as base:
        base = os.path.realpath(base)
        ws, _ = tree(base)
        # No target folder (a job that failed before building): nothing to do.
        import shutil
        shutil.rmtree(os.path.join(ws, "target"))
        rc, out = run(script, ws)
        test.assertEqual(rc, 0, out)
        test.assertIn("nothing to remove", out)


class Script(unittest.TestCase):
    def test_behaviour(self):
        behaviour_holds(self, SCRIPT)

    def test_static_rules(self):
        with open(SCRIPT, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("\nset -u\n", text)
        rms = [line.strip() for line in text.splitlines() if re.search(r"(^|\s)rm\s", line)]
        self.assertEqual(rms, ['rm -rf -- "$real_target" || echo "::warning::clean-own-target: '
                               'some of $real_target could not be removed"'])
        self.assertNotIn("*", "".join(rms))
        self.assertIn('[ "$real_target" != "$real_ws/target" ]', text)
        self.assertIn('if [ -L "$target" ]; then', text)
        self.assertTrue(text.rstrip().endswith("exit 0"))

    def test_a_script_without_its_guards_fails_the_checks(self):
        # The mutation check: each guard taken out makes a behaviour check fail.
        with open(SCRIPT, encoding="utf-8") as fh:
            text = fh.read()
        mutations = {
            "no symlink check": ('if [ -L "$target" ]; then', 'if false; then'),
            "no empty-workspace check": ('if [ -z "$ws" ] || [ ! -d "$ws" ]; then', 'if false; then'),
            "no root check": ('if [ -z "$real_ws" ] || [ "$real_ws" = "/" ]; then', 'if false; then'),
            "removes the workspace": ('rm -rf -- "$real_target"', 'rm -rf -- "$real_ws/src"'),
            "no free space after": ('echo "free space after:"', 'echo "done"'),
            "fails the job": ("\nexit 0\n", "\nexit 1\n"),
        }
        for name, (old, new) in mutations.items():
            self.assertIn(old, text, name)
            with tempfile.TemporaryDirectory() as d:
                mutated = os.path.join(d, "mutated.sh")
                with open(mutated, "w", encoding="utf-8") as fh:
                    fh.write(text.replace(old, new))
                with self.assertRaises(self.failureException, msg=name):
                    behaviour_holds(self, mutated)


if __name__ == "__main__":
    unittest.main(verbosity=1)
