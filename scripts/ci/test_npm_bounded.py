"""scripts/contract/npm-bounded.sh with fake npm commands (#1860).

The install of OpenClaw `latest` hung for 46 min at 1.5 percent CPU (train
214) and ignored TERM (train 216), while a healthy one on the arm64
containers takes about 25 min. The script stops an attempt that makes no
progress (the watched folders do not grow), or that passes its cap, with
TERM and then KILL to its process group, and runs a failed attempt once
more with the first output kept. Here the limits are seconds, the fakes
are small shell scripts, and nothing is installed.

Run: python3 -I scripts/ci/test_npm_bounded.py (standard library only).
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "contract" / "npm-bounded.sh"
INSTALL = ROOT / "scripts" / "contract" / "install-openclaw.sh"
LABEL = "openclaw@2026.12.13"

# The fakes. $W is the watched folder, $L the logs folder, $P the file
# that gets the fake's own pid.
SUCCEEDS = 'echo "added 338 packages in 1s"\n'
# Ignores TERM, as npm did on train 216, and starts a child that would
# hold the output open if only the fake itself were killed.
STALLS = """trap '' TERM
echo "$$" >> "$P"
echo "stalled attempt output"
sleep 600 &
echo "$!" >> "$P"
while :; do sleep 1; done
"""
# The growers append 16 KiB every 0.2 s to one file: every tick adds to
# the watched folder, in a retry too (a file rewritten at the same size
# would not, the flake of run 49838939181). The no-progress window is 20
# ticks (4 s) or more.
TICK = """grow() { head -c 16384 /dev/zero >> "$W/grown"; sleep 0.2; }
"""
# Longer in all than the no-progress window, but the folder grows.
GROWS_SLOWLY = TICK + """i=0
while [ $i -lt 40 ]; do grow; i=$((i + 1)); done
echo "added 1 package in 8s"
"""
# Grows for ever: only the cap stops it.
GROWS_FOR_EVER = TICK + """while :; do grow; done
"""
# The first attempt stalls, the second succeeds. Which attempt it is comes
# from the script's own log file, which exists before the command starts:
# a counter the fake writes could be missed by an attempt stopped before
# its first line ran (seen under a load of 85).
STALLS_THEN_SUCCEEDS = """if [ ! -e "$L/npm-attempt-2.log" ]; then
  trap '' TERM
  echo "first attempt output"
  while :; do sleep 1; done
fi
echo "second attempt output"
"""
FAILS = 'echo "npm error code E404"\nexit 3\n'


class NpmBounded(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="npm-bounded-"))
        self.watch = self.tmp / "watch"
        self.watch.mkdir()
        self.logs = self.tmp / "logs"
        self.pids = self.tmp / "pids"

    def tearDown(self) -> None:
        for p in self.pids.read_text().split() if self.pids.exists() else []:
            try:
                os.kill(int(p), 9)
            except (ProcessLookupError, ValueError):
                pass
        subprocess.run(["rm", "-rf", str(self.tmp)], check=False)

    def run_fake(
        self, body: str, cap: int = 60, idle: int = 4
    ) -> tuple[subprocess.CompletedProcess[str], float]:
        fake = self.tmp / "fake-npm.sh"
        fake.write_text("#!/bin/sh\n" + body)
        fake.chmod(0o755)
        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "W": str(self.watch),
            "L": str(self.logs),
            "P": str(self.pids),
            "BATONLY_NPM_IDLE_SECS": str(idle),
            "BATONLY_NPM_CAP_SECS": str(cap),
            "BATONLY_NPM_GRACE_SECS": "1",
            "BATONLY_NPM_POLL_SECS": "1",
        }
        t0 = time.monotonic()
        r = subprocess.run(
            ["bash", str(SCRIPT), LABEL, str(self.logs), str(self.watch), "--", str(fake)],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        return r, time.monotonic() - t0

    @staticmethod
    def said(r: subprocess.CompletedProcess[str]) -> list[str]:
        """The script's own lines on standard error, in order (bash may add
        a job-control note of its own; it is not one of them)."""
        return [ln for ln in r.stderr.splitlines() if ln.startswith(f"{LABEL}: ")]

    def alive(self, pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        # A zombie still answers signal 0; it is gone for every purpose here.
        out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
        return out.stdout.strip() not in ("", "Z") and not out.stdout.strip().startswith("Z")

    def test_a_quick_install_passes_once(self) -> None:
        r, _ = self.run_fake(SUCCEEDS)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.said(r), [], r.stderr)
        self.assertIn("added 338 packages", r.stdout)
        self.assertTrue((self.logs / "npm-attempt-1.log").exists())
        self.assertFalse((self.logs / "npm-attempt-2.log").exists())

    def test_a_slow_install_that_grows_is_not_stopped(self) -> None:
        # 30 ticks of no-progress window, 8 s or more in all.
        r, took = self.run_fake(GROWS_SLOWLY, idle=6)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.said(r), [], r.stderr)
        self.assertGreaterEqual(took, 8.0)
        self.assertIn("added 1 package", r.stdout)
        self.assertNotIn("no progress", r.stderr)
        self.assertFalse((self.logs / "npm-attempt-2.log").exists())

    def test_a_stalled_install_is_killed_twice_and_fails_with_the_package(self) -> None:
        # The cap (60 s) is far beyond the no-progress window: only that stops
        # it. The window (8 s) leaves the fake time to start and print under
        # load before it is stopped.
        r, took = self.run_fake(STALLS, cap=60, idle=8)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("made no progress", self.said(r)[0], r.stderr)
        self.assertLess(took, 60.0)
        self.assertIn(f"{LABEL}: npm attempt 1 of 2 made no progress for", r.stderr)
        self.assertIn(f"{LABEL}: npm attempt 2 of 2 made no progress for", r.stderr)
        self.assertIn("the npm cache and the package folder did not grow", r.stderr)
        self.assertIn("KILL after 1 s", r.stderr)
        self.assertIn(f"{LABEL}: npm failed twice", r.stderr)
        # Both attempts' output is printed and kept.
        self.assertEqual(r.stdout.count("stalled attempt output"), 2)
        self.assertIn("stalled attempt output", (self.logs / "npm-attempt-1.log").read_text())
        # Every process of both attempts is gone, TERM ignored or not.
        pids = [int(p) for p in self.pids.read_text().split()]
        self.assertEqual(len(pids), 4, pids)
        time.sleep(0.5)
        self.assertEqual([p for p in pids if self.alive(p)], [])

    def test_one_retry_keeps_the_first_output(self) -> None:
        r, _ = self.run_fake(STALLS_THEN_SUCCEEDS, cap=60, idle=8)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("made no progress", self.said(r)[0], r.stderr)
        self.assertIn("first attempt output", r.stdout)
        self.assertIn("second attempt output", r.stdout)
        self.assertLess(r.stdout.index("first attempt output"), r.stdout.index("second attempt output"))
        self.assertIn("trying once more", r.stderr)
        self.assertIn("first attempt output", (self.logs / "npm-attempt-1.log").read_text())

    def test_the_cap_stops_an_install_that_keeps_growing(self) -> None:
        # The no-progress window (60 s) is far beyond the cap: only the cap
        # can stop it, however slow the machine.
        r, took = self.run_fake(GROWS_FOR_EVER, cap=4, idle=60)
        self.assertEqual(r.returncode, 1, r.stderr)
        said = self.said(r)
        self.assertIn("the cap per attempt", said[0], r.stderr)
        self.assertIn("attempt 2 of 2", said[2], r.stderr)
        self.assertIn("the cap per attempt", said[2], r.stderr)
        self.assertNotIn("no progress", r.stderr)
        self.assertLess(took, 40.0)

    def test_a_failing_npm_is_tried_twice_with_its_status(self) -> None:
        r, _ = self.run_fake(FAILS)
        self.assertEqual(r.returncode, 1)
        self.assertIn("failed (status 3)", self.said(r)[0], r.stderr)
        self.assertEqual(r.stdout.count("npm error code E404"), 2)
        self.assertIn(f"{LABEL}: npm attempt 1 of 2 failed (status 3)", r.stderr)
        self.assertIn("last status 3", r.stderr)


class InstallUsesIt(unittest.TestCase):
    def test_both_npm_runs_go_through_the_bound(self) -> None:
        text = INSTALL.read_text()
        lines = [ln.strip() for ln in text.splitlines()]
        npm_runs = [ln for ln in lines if ln.startswith(("npm ci", "npm install"))]
        self.assertEqual(len(npm_runs), 2, npm_runs)
        for run in npm_runs:
            prev = lines[lines.index(run) - 1]
            self.assertTrue(
                prev.startswith('"$HERE/npm-bounded.sh" "openclaw@$version"') and prev.endswith("-- \\"),
                f"{run!r} is not run through npm-bounded.sh: {prev!r}",
            )
            self.assertIn('"$npm_config_cache" "$prefix/pkg"', prev)


if __name__ == "__main__":
    sys.exit(unittest.main())
