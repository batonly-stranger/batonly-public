#!/usr/bin/env python3
"""The key-rotation drill, release side (#263 task 6, #207).

Run: python3 -I scripts/release/test_release_rotation_drill.py

Walks the owner's runbook (docs/security/key-rotation-runbook.md) with
THROWAWAY keys made by the `minisign` command in a temp directory: three
keys, A (current), B (standby), C (the next standby). The real keys are never
read, and the real standby secret never leaves its hardware key. The steps run
the real scripts (`keyset.py`, `signing-time.py guard`), as the release and
Publish update workflows do:

  1. Release N, signed by A, files {A, B}.
  2. Planned rotation: files {B, C}, A retired. Release N+1 signed by B passes
     the publish guard against N; one signed by A needs --allow-retired-signing.
  3. Replay: a release signed at an older time than the one the feed serves
     is refused, with or without a key change.
  4. Emergency rotation over a far-future release of the compromised key A:
     refused without `--rotation`, passes with it.
  5. The standby signing early is refused by the key check unless the
     deliberate flag is passed (as only this drill does), and no workflow
     passes the flag.

The client half of the drill (a build embedding {A, B}, the key floor, the
refusal codes `update_key_retired` and `update_key_unknown`, a replayed older
signing time) runs in Rust: crates/batonly-update/src/tests.rs,
`the_rotation_drill_end_to_end`.

Skipped without the minisign command; with BATONLY_REQUIRE_MINISIGN=1 (CI
sets it) it fails instead.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
COMMIT = "0123456789abcdef0123456789abcdef01234567"
# Signing times: T, and far past any clock (a time a compromised key could
# have put on a release).
T = 1795000000
FAR = T + 10 * 365 * 86400
REQUIRE_MINISIGN = os.environ.get("BATONLY_REQUIRE_MINISIGN") == "1"


@unittest.skipUnless(REQUIRE_MINISIGN or shutil.which("minisign"), "needs the minisign command")
class Drill(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not shutil.which("minisign"):
            raise AssertionError("BATONLY_REQUIRE_MINISIGN=1, but there is no minisign command on PATH")
        cls.keys = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.keys)
        for name in "abc":
            subprocess.run(
                ["minisign", "-G", "-W", "-p", str(cls.keys / f"{name}.pub"), "-s", str(cls.keys / f"{name}.key")],
                stdin=subprocess.DEVNULL,
                check=True,
                capture_output=True,
            )

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.files = self.tmp / "scripts-release"
        self.files.mkdir()
        self.count = 0

    # -- helpers -----------------------------------------------------------

    def set_files(self, **roles: str | None) -> None:
        """Make the key folder hold exactly these files (file name -> key; None removes it)."""
        for name in ("minisign.pub", "minisign-next.pub", "minisign-retired.pub", "signing.pub"):
            (self.files / name).unlink(missing_ok=True)
        for role, key in roles.items():
            if key is not None:
                shutil.copy(self.keys / f"{key}.pub", self.files / f"{role.replace('_', '-')}.pub")

    def keyset(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-I", str(HERE / "keyset.py"), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )

    def release(self, tag: str, key: str, t: int) -> Path:
        self.count += 1
        d = self.tmp / f"r{self.count}-{tag}"
        d.mkdir()
        (d / "SHA256SUMS").write_text("0" * 64 + f"  batonly-{tag[1:]}-linux-x86_64.tar.gz\n")
        subprocess.run(
            [
                "minisign", "-S", "-s", str(self.keys / f"{key}.key"), "-m", str(d / "SHA256SUMS"),
                "-t", f"batonly {tag} {COMMIT} timestamp:{t}",
            ],
            stdin=subprocess.DEVNULL,
            check=True,
            capture_output=True,
        )
        return d

    def guard(self, new: Path, new_tag: str, feed: Path, feed_tag: str, rotation: bool = False) -> subprocess.CompletedProcess:
        args = [sys.executable, "-I", str(HERE / "signing-time.py"), "guard"]
        if rotation:
            args.append("--rotation")
        args += [str(self.files), str(new), new_tag, str(feed), feed_tag]
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True)

    def ok(self, r: subprocess.CompletedProcess) -> str:
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def refused(self, r: subprocess.CompletedProcess, text: str) -> None:
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(text, r.stderr)

    # -- the drill ---------------------------------------------------------

    def test_planned_rotation_then_replay(self) -> None:
        # 1. Release N, signed by A; files {A current, B standby}.
        self.set_files(minisign="a", minisign_next="b")
        self.ok(self.keyset("check", str(self.files), "--require-standby"))
        n = self.release("v0.9.3", "a", T)
        self.ok(self.guard(n, "v0.9.3", self.release("v0.9.2", "a", T - 100), "v0.9.2"))

        # The standby must not sign yet.
        self.set_files(minisign="a", minisign_next="b", signing="b")
        r = self.keyset("check", str(self.files))
        self.assertEqual(r.returncode, 1)
        self.assertIn("--allow-standby-signing", r.stderr)

        # 2. Planned rotation: {B current, C standby}, A retired.
        self.set_files(minisign="b", minisign_next="c", minisign_retired="a")
        self.ok(self.keyset("check", str(self.files), "--require-standby"))
        n1 = self.release("v0.9.4", "b", T + 100)
        self.assertIn("signed by minisign-retired.pub", self.ok(self.guard(n1, "v0.9.4", n, "v0.9.3")))

        # The variant signed by A (some supported client predates B) needs
        # the deliberate flag, then verifies against the signing key A.
        self.set_files(minisign="b", minisign_next="c", minisign_retired="a", signing="a")
        r = self.keyset("check", str(self.files))
        self.assertEqual(r.returncode, 1)
        self.assertIn("--allow-retired-signing", r.stderr)
        self.ok(self.keyset("check", str(self.files), "--allow-retired-signing"))
        n1_by_a = self.release("v0.9.4", "a", T + 100)
        self.ok(self.guard(n1_by_a, "v0.9.4", n, "v0.9.3"))
        # B's release does not verify against the signing key A.
        self.refused(self.guard(n1, "v0.9.4", n, "v0.9.3"), "signature doesn't verify")

        # 3. Replay: an older signing time than the feed's is refused, signed
        # by either key.
        self.set_files(minisign="b", minisign_next="c", minisign_retired="a")
        self.refused(self.guard(self.release("v0.9.5", "b", T + 99), "v0.9.5", n1, "v0.9.4"), "was signed at")
        # The same time is fine.
        self.ok(self.guard(self.release("v0.9.5", "b", T + 100), "v0.9.5", n1, "v0.9.4"))
        # A retired key never signs a new release without the flag.
        self.set_files(minisign="b", minisign_next="c", minisign_retired="a", signing="a")
        self.refused(self.guard(self.release("v0.9.6", "a", T + 200), "v0.9.6", n, "v0.9.3", rotation=True), "is a retired key")

    def test_emergency_rotation_over_a_far_future_release(self) -> None:
        # A is believed compromised and signed a release dated far ahead.
        self.set_files(minisign="b", minisign_next="c", minisign_retired="a")
        self.ok(self.keyset("check", str(self.files), "--require-standby"))
        feed = self.release("v0.9.3", "a", FAR)
        new = self.release("v0.9.4", "b", int(time.time()) - 60)
        self.refused(self.guard(new, "v0.9.4", feed, "v0.9.3"), "was signed at")
        out = self.ok(self.guard(new, "v0.9.4", feed, "v0.9.3", rotation=True))
        self.assertIn("not compared", out)
        # `rotation` is only for a feed release signed by a retired key.
        self.refused(
            self.guard(new, "v0.9.4", self.release("v0.9.3", "b", FAR), "v0.9.3", rotation=True),
            "only for a feed release signed by a retired key",
        )

    def test_the_standby_signs_only_with_the_drill_flag_and_no_workflow_passes_it(self) -> None:
        self.set_files(minisign="a", minisign_next="b", signing="b")
        self.assertEqual(self.keyset("check", str(self.files)).returncode, 1)
        self.assertEqual(self.keyset("signing-key", str(self.files)).returncode, 1)
        self.ok(self.keyset("check", str(self.files), "--allow-standby-signing"))
        # Not a workflow, not a script other than the drill's own tests.
        for path in (ROOT / ".github").rglob("*"):
            if path.is_file():
                self.assertNotIn("--allow-standby-signing", path.read_text(errors="replace"), str(path))
        for path in (ROOT / "scripts").rglob("*.sh"):
            self.assertNotIn("--allow-standby-signing", path.read_text(errors="replace"), str(path))
        allowed = {"keyset.py", "test_release_keys.py", "test_release_publish.py", "test_release_rotation_drill.py", "signing-time.py"}
        for path in (ROOT / "scripts").rglob("*.py"):
            if "--allow-standby-signing" in path.read_text(errors="replace"):
                self.assertIn(path.name, allowed, str(path))

    def test_preflight_refuses_a_rotation_the_last_release_cannot_verify(self) -> None:
        prev = self.tmp / "previous"
        prev.mkdir()

        def put(folder: Path, **roles: str) -> None:
            for role, key in roles.items():
                shutil.copy(self.keys / f"{key}.pub", folder / f"{role.replace('_', '-')}.pub")

        # The last release carried {A, B}; the rotation commits {B, C}, A retired.
        put(prev, minisign="a", minisign_next="b")
        put(self.files, minisign="b", minisign_next="c", minisign_retired="a")
        self.assertIn("embed", self.ok(self.keyset("preflight", str(prev), str(self.files))))
        # C would sign too early: the last release never carried it.
        put(self.files, minisign="c", minisign_next="b", minisign_retired="a")
        r = self.keyset("preflight", str(prev), str(self.files))
        self.assertEqual(r.returncode, 1)
        self.assertIn("don't embed", r.stderr)
        put(self.files, minisign="b", minisign_next="c", minisign_retired="a")
        # The last release had no standby at all.
        (prev / "minisign-next.pub").unlink()
        r = self.keyset("preflight", str(prev), str(self.files))
        self.assertEqual(r.returncode, 1)
        self.assertIn("no standby key", r.stderr)

    def test_preflight_refuses_the_wrong_previous_folder(self) -> None:
        # The new tree as its own previous, by path and by copy.
        self.set_files(minisign="b", minisign_next="c", minisign_retired="a")
        r = self.keyset("preflight", str(self.files), str(self.files))
        self.assertEqual(r.returncode, 1)
        self.assertIn("same folder", r.stderr)
        copy = self.tmp / "copy"
        shutil.copytree(self.files, copy)
        r = self.keyset("preflight", str(copy), str(self.files))
        self.assertEqual(r.returncode, 1)
        self.assertIn("same key files", r.stderr)

    def test_preflight_does_not_count_retired_keys_as_embedded(self) -> None:
        prev = self.tmp / "previous"
        prev.mkdir()
        # The last release embedded {B, C}, with A already retired.
        for name, key in (("minisign.pub", "b"), ("minisign-next.pub", "c"), ("minisign-retired.pub", "a")):
            shutil.copy(self.keys / f"{key}.pub", prev / name)
        # The tree would sign with A (retired), a different key set from the previous.
        self.set_files(minisign="c", minisign_next="b", minisign_retired="a", signing="a")
        r = self.keyset("preflight", str(prev), str(self.files), "--allow-retired-signing")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("don't embed", r.stderr)

    def test_the_real_key_files_pass_the_check(self) -> None:
        """The committed key files, as they are now (the standby key is committed)."""
        r = self.keyset("check", str(HERE))
        self.assertEqual(r.returncode, 0, r.stderr)
        have_standby = (HERE / "minisign-next.pub").exists()
        r = self.keyset("check", str(HERE), "--require-standby")
        self.assertEqual(r.returncode == 0, have_standby, r.stderr)
        if not have_standby:
            self.assertRegex(r.stderr, re.escape("minisign-next.pub is missing"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
