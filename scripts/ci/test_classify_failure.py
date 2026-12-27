#!/usr/bin/env python3
"""Tests for classify-failure.py: real log excerpts from 4 Dec 2026 and a few
hand-made mixes. Run: python3 -I scripts/ci/test_classify_failure.py"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "testdata", "failure-logs")
spec = importlib.util.spec_from_file_location("classify_failure", os.path.join(HERE, "classify-failure.py"))
cf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cf)


def read(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as fh:
        return fh.read()


class Real(unittest.TestCase):
    def test_unpair_e2e_unregistered_is_a_new_failure(self):
        self.assertEqual(
            cf.classify(read("unpair-e2e-windows.log")),
            "new-test-failure a_stale_pair_remove_after_pairing_again_while_b_runs_is_ignored",
        )

    def test_unpair_e2e_registered_is_a_known_flake(self):
        reg = {"a_stale_pair_remove_after_pairing_again_while_b_runs_is_ignored"}
        self.assertEqual(
            cf.classify(read("unpair-e2e-windows.log"), reg),
            "known-flake a_stale_pair_remove_after_pairing_again_while_b_runs_is_ignored",
        )

    def test_relay_reset_is_a_test_failure_not_infra(self):
        # The log says ConnectionReset, but a test failed: not a network class.
        self.assertEqual(
            cf.classify(read("relay-reset-windows.log")),
            "new-test-failure repeated_rate_limit_violations_close_4008",
        )

    def test_python_download_timeout(self):
        self.assertEqual(cf.classify(read("python-download-timeout.log")), "infra-download")

    def test_openclaw_registry_name_has_a_module_prefix(self):
        reg = {"openclaw_copies_served::a_skill_changed_while_a_turn_works_stops_that_turn"}
        self.assertEqual(
            cf.classify(read("openclaw-overload-macos.log"), reg),
            "known-flake a_skill_changed_while_a_turn_works_stops_that_turn",
        )


class Synthetic(unittest.TestCase):
    def test_timeout(self):
        self.assertEqual(cf.classify(read("timeout-70min.log")), "timeout")

    def test_timeout_by_api_conclusion(self):
        self.assertEqual(cf.classify("nothing useful here\n", conclusion="timed_out"), "timeout")

    def test_runner_lost(self):
        self.assertEqual(cf.classify(read("runner-lost.log")), "runner-lost")

    def test_build_error(self):
        self.assertEqual(cf.classify(read("build-error.log")), "build-error")

    def test_unknown(self):
        self.assertEqual(cf.classify("##[error]Process completed with exit code 1.\n"), "unknown")

    def test_mixed_run_is_known_only_when_every_test_is_registered(self):
        log = "test a ... FAILED\ntest b ... FAILED\ntest result: FAILED. 1 passed; 2 failed\n"
        self.assertEqual(cf.classify(log, {"a", "b"}), "known-flake a b")
        self.assertEqual(cf.classify(log, {"a"}), "new-test-failure b")

    def test_timeout_wins_over_a_half_run_with_a_failed_test(self):
        log = "test a ... FAILED\nThe job running on runner x has exceeded the maximum execution time of 70 minutes.\n"
        self.assertEqual(cf.classify(log), "timeout")

    def test_network_noise_inside_a_failed_test_run_stays_a_test_failure(self):
        log = "test a ... FAILED\nerror sending request for url (http://127.0.0.1:1/)\n"
        self.assertEqual(cf.classify(log), "new-test-failure a")

    def test_ansi_and_timestamps_are_ignored(self):
        log = "2026-12-04T10:54:20.7765074Z \x1b[31mtest a ... FAILED\x1b[0m\n"
        self.assertEqual(cf.classify(log), "new-test-failure a")


class Cli(unittest.TestCase):
    def run_cli(self, *args, stdin=None):
        return subprocess.run(
            [sys.executable, "-I", os.path.join(HERE, "classify-failure.py"), *args],
            input=stdin, capture_output=True, text=True,
        )

    def test_file_and_registry(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("# comment\nrepeated_rate_limit_violations_close_4008 | #1037 note\n")
        try:
            r = self.run_cli("--registry", fh.name, os.path.join(DATA, "relay-reset-windows.log"))
        finally:
            os.unlink(fh.name)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "known-flake repeated_rate_limit_violations_close_4008")

    def test_stdin(self):
        r = self.run_cli("--registry", "/nonexistent", "-", stdin=read("python-download-timeout.log"))
        self.assertEqual(r.stdout.strip(), "infra-download")

    def test_unknown_option(self):
        self.assertEqual(self.run_cli("--nope").returncode, 2)


if __name__ == "__main__":
    unittest.main()
