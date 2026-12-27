#!/usr/bin/env python3
"""Tests for windows-needed.py. Run: python3 -I scripts/ci/test_windows_needed.py"""
import importlib.util
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", ".."))
DATA = os.path.join(HERE, "testdata", "windows-needed")
spec = importlib.util.spec_from_file_location("windows_needed", os.path.join(HERE, "windows-needed.py"))
wn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wn)


def run(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as fh:
        return wn.verdict(fh.read())


def diff(path, line="+x", old=None):
    return f"diff --git a/{old or path} b/{path}\n--- a/{old or path}\n+++ b/{path}\n@@ -1 +1 @@\n{line}\n"


class Fixtures(unittest.TestCase):
    def test_a_windows_path_runs(self):
        self.assertTrue(run("run-windows-path.diff").startswith("RUN path: scripts/ci/windows-runner/"))

    def test_a_cfg_windows_line_runs_even_in_an_allowed_file(self):
        self.assertTrue(run("run-cfg-windows.diff").startswith("RUN a changed line mentions Windows"))

    def test_a_pure_linux_only_diff_skips(self):
        self.assertEqual(run("skip-linux-only.diff"), "SKIP")


class Rule(unittest.TestCase):
    def test_rust_manifest_workflow_app_and_unknown_paths_run(self):
        for p in ("crates/batonly-relay/src/lib.rs", "Cargo.toml", "Cargo.lock",
                  ".github/workflows/ci.yml", "apps/desktop/src/App.svelte",
                  "scripts/ci/changed-crates.py", "scripts/contract/versions.env", "LICENSE"):
            self.assertTrue(wn.verdict(diff(p)).startswith("RUN"), p)

    def test_files_that_are_read_or_named_run(self):
        extra = ["docs/protocol/errors.md", "README.md", "CONTRIBUTING.md"]
        for p in sorted(wn.REFERENCED_DOCS) + extra:
            self.assertTrue(wn.verdict(diff(p)).startswith("RUN path"), p)

    def test_any_rename_or_copy_runs(self):
        self.assertTrue(wn.verdict(diff("docs/dev/notes.md", old="docs/protocol/mode3.md")).startswith("RUN ambiguous"))
        same = "diff --git a/docs/a.md b/docs/a.md\nsimilarity index 100%\nrename from docs/z.md\nrename to docs/a.md\n"
        self.assertTrue(wn.verdict(same).startswith("RUN renamed"))
        copy = "diff --git a/docs/a.md b/docs/a.md\ncopy from crates/x.rs\ncopy to docs/a.md\n"
        self.assertTrue(wn.verdict(copy).startswith("RUN renamed"))

    def test_a_rename_that_hides_its_destination_behind_b_slash_runs(self):
        """B-1 of the #1106 review: git does not quote spaces in headers."""
        self.assertTrue(run("run-rename-hidden-destination.diff").startswith("RUN"))
        header_only = "diff --git a/docs/a.md b/docs/foo.md b/crates/x.md\nsimilarity index 100%\n"
        self.assertTrue(wn.verdict(header_only).startswith("RUN ambiguous"))
        same_name = "diff --git a/docs/a b/c.md b/docs/a b/c.md\n"
        self.assertTrue(wn.verdict(same_name).startswith("RUN ambiguous"))

    def test_git_binary_patch_and_mode_only_changes(self):
        self.assertTrue(wn.verdict("diff --git a/docs/a.md b/docs/a.md\nGIT binary patch\n").startswith("RUN binary"))
        mode = "diff --git a/crates/x.sh b/crates/x.sh\nold mode 100644\nnew mode 100755\n"
        self.assertTrue(wn.verdict(mode).startswith("RUN path"))

    def test_target_os_in_a_removed_line_runs(self):
        self.assertTrue(wn.verdict(diff("scripts/ci/linux-runner/x.sh", '-# target_os = "linux"')).startswith("RUN a changed"))

    def test_empty_binary_and_odd_input_run(self):
        self.assertTrue(wn.verdict("").startswith("RUN"))
        self.assertTrue(wn.verdict("diff --git a/docs/a.md b/docs/a.md\nBinary files differ\n").startswith("RUN"))
        self.assertTrue(wn.verdict('diff --git "a/docs/\\303\\251.md" "b/docs/\\303\\251.md"\n').startswith("RUN"))
        self.assertTrue(wn.verdict(diff("docs/../crates/x.md")).startswith("RUN"))

    def scan(self, tops, pattern, suffixes):
        found = set()
        for top in tops:
            for root, dirs, files in os.walk(os.path.join(REPO, top)):
                dirs[:] = [d for d in dirs if d not in ("target", "node_modules", "gen", "testdata")]
                for f in files:
                    if f.endswith(suffixes) and "windows-needed" not in f and "windows_needed" not in f:
                        with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
                            found.update(pattern.findall(fh.read()))
        return found

    def test_docs_written_out_as_relative_strings_in_rust_run(self):
        """Proves only this: a doc or script that a Rust source in crates/ or
        apps/desktop/src-tauri names as a quoted `../…` literal is a RUN path.
        Computed paths (join()), other directories and other spellings are not
        seen by this scan."""
        pat = re.compile(r'"(?:\.\./)+((?:docs|scripts)/[A-Za-z0-9_./-]+\.(?:md|toml|json|txt|sh))"')
        found = self.scan(("crates", "apps/desktop/src-tauri"), pat, (".rs",))
        self.assertTrue(found, "the scan found nothing: is the pattern still right?")
        self.assertEqual(sorted(p for p in found if wn.linux_only(p)), [])

    def test_docs_named_by_workflows_and_scripts_run(self):
        """Proves only this: a docs/ path written out in a workflow or in the
        release, CI or contract scripts is a RUN path. Names of files that do
        not exist (made-up paths in script tests) are left out."""
        pat = re.compile(r"(docs/[A-Za-z0-9_./-]+\.(?:md|json|txt|toml))")
        found = self.scan((".github/workflows", "scripts/release", "scripts/ci", "scripts/contract"),
                          pat, (".yml", ".py", ".sh", ".js", ".ps1"))
        found = {p for p in found if os.path.exists(os.path.join(REPO, p))}
        self.assertTrue(found, "the scan found nothing: is the pattern still right?")
        self.assertEqual(sorted(p for p in found if wn.linux_only(p)), [])


if __name__ == "__main__":
    unittest.main()
