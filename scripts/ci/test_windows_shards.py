#!/usr/bin/env python3
"""The full Windows leg of clippy + test runs as two parts (16 Dec 2026):
check-hosted-1 and check-hosted-2, each building what it tests, and
check-hosted, the build-free job with the name the rulesets require, which
needs both. Since 17 Dec 2026 the split is by measured time (steerer: the
part on the slower Azure runner set the train's pace): part 1 runs clippy
and the whole connector, part 2 every other crate. This checks:

  - every workspace crate is tested by exactly one part, and a crate split
    by target has every target, each tests/*.rs binary included, in exactly
    one part (scripts/ci/test_linux_shards.py's checker);
  - part 1 tests the connector whole and part 2 everything else;
  - clippy runs once, in part 1, over the whole workspace;
  - the two parts have the very same `if`, runner expression, time limit and
    setup, and check-hosted the same `if`, so all three skip together;
  - check-hosted builds nothing, has no permissions, and passes only when
    both parts ended in `success`;
  - the merge gate needs both parts.

Run: python3 -I scripts/ci/test_windows_shards.py
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_linux_shards import (WORKFLOW, check_cover, doc_tests, job_block, targets_of_crate,  # noqa: E402
                               workspace_crates, workspace_dirs)

PARTS = ("check-hosted-1", "check-hosted-2")


def tests_of(block):
    """The `cargo test` arguments a part runs on a push (not the PR-crates step)."""
    return re.findall(r"\n      - run: cargo test --locked ([^\n]+)\n", block)


def field(block, key):
    m = re.search(rf"\n    {key}: >-\n((?:      .*\n)+)", block) or re.search(rf"\n    {key}: (.*)\n", block)
    return " ".join(m.group(1).split()) if m else None


class WindowsShards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(WORKFLOW, encoding="utf-8") as fh:
            cls.text = fh.read()
        cls.parts = {p: job_block(cls.text, p) for p in PARTS}
        cls.summary = job_block(cls.text, "check-hosted")

    def test_every_crate_and_test_binary_in_exactly_one_part(self):
        dirs = workspace_dirs()
        args = tests_of(self.parts["check-hosted-1"]) + tests_of(self.parts["check-hosted-2"])
        self.assertEqual(len(tests_of(self.parts["check-hosted-1"])), 1)
        self.assertEqual(len(tests_of(self.parts["check-hosted-2"])), 1)
        check_cover(args, workspace_crates(), {n: targets_of_crate(d) for n, d in dirs.items()})
        self.assertEqual(doc_tests(dirs["batonly-connector"]), [])

    def test_the_split_by_measured_time(self):
        # Part 1: clippy and the connector (its library, programs and every
        # tests/*.rs binary); part 2: every other crate. A crate added later
        # lands in part 2 by itself.
        self.assertEqual(tests_of(self.parts["check-hosted-1"]), ["-p batonly-connector"])
        self.assertEqual(tests_of(self.parts["check-hosted-2"]), ["--workspace --exclude batonly-connector"])
        # Mutation: the connector in both parts, or in neither, fails the cover.
        members = workspace_crates()
        with self.assertRaisesRegex(AssertionError, "batonly-connector is tested twice"):
            check_cover(["-p batonly-connector", "--workspace"], members)
        with self.assertRaisesRegex(AssertionError, "in no shard: batonly-connector"):
            check_cover(["--workspace --exclude batonly-connector"], members)

    def test_clippy_once_in_part_1(self):
        self.assertEqual(self.parts["check-hosted-1"].count("cargo clippy"), 1)
        self.assertIn("\n      - run: cargo clippy --locked --workspace --all-targets -- -D warnings\n", self.parts["check-hosted-1"])
        self.assertNotIn("cargo clippy", self.parts["check-hosted-2"])
        self.assertNotIn("cargo", self.summary)

    def test_the_parts_are_alike(self):
        one, two = self.parts["check-hosted-1"], self.parts["check-hosted-2"]
        for key in ("needs", "if", "runs-on", "timeout-minutes"):
            self.assertEqual(field(one, key), field(two, key), key)
        self.assertEqual(field(self.summary, "if"), field(one, "if"))
        self.assertEqual(field(one, "runs-on"), "windows-2025")
        # The same steps but for the tests: the setup is shared word for word.
        def setup(b):
            return b.split("      - run: cargo clippy", 1)[0].split("      # Part ", 1)[0].split("    steps:\n", 1)[1]
        self.assertEqual(setup(one), setup(two))
        self.assertEqual(self.parts["check-hosted-1"].count("cargo test (the PR's crates and their dependents)"), 1)
        self.assertNotIn("the PR's crates", self.parts["check-hosted-2"])

    def test_the_summary_needs_both_and_builds_nothing(self):
        s = self.summary
        self.assertIn("\n    name: clippy + test (windows-latest)\n", s)
        self.assertIn("\n    needs: [changes, tree-proven, check-hosted-1, check-hosted-2]\n", s)
        self.assertIn("\n    permissions: {}\n", s)
        self.assertIn('if [ "${PART1}" = "success" ] && [ "${PART2}" = "success" ]; then', s)
        self.assertIn("PART1: ${{ needs.check-hosted-1.result }}", s)
        self.assertIn("PART2: ${{ needs.check-hosted-2.result }}", s)
        self.assertIn("!cancelled()", field(s, "if"))
        self.assertNotIn("Windows", field(s, "runs-on"))

    def test_the_gate_needs_both_parts(self):
        gate = job_block(self.text, "merge-gate")
        for job in ("check-hosted", "check-hosted-1", "check-hosted-2"):
            self.assertIn(f"\n      - {job}\n", gate)


if __name__ == "__main__":
    unittest.main(verbosity=1)
