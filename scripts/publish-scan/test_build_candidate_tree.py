#!/usr/bin/env python3
"""Tests for scripts/publish-scan/build_candidate_tree.py (R33, #2064).

Run: python3 -I scripts/publish-scan/test_build_candidate_tree.py
Standard library and git only. Every repo here is made up, in a temporary folder.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUILD = HERE / "build_candidate_tree.py"
SCANNER = HERE / "publish_scan.py"
PUBLIC_CHECK = HERE.parent / "ci" / "public_repo_check.py"
LIST = "scripts/publish-scan/held-back-paths.txt"
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]


def make_repo(root, files, links=None, attrs=None):
    """files: path -> text. The scanner is copied in, as in the real repo."""
    root = Path(root)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    files = dict(files)
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            p.write_bytes(text)
        else:
            p.write_text(text, encoding="utf-8")
    (root / "scripts/publish-scan").mkdir(parents=True, exist_ok=True)
    shutil.copy(SCANNER, root / "scripts/publish-scan/publish_scan.py")
    for rel, target in (links or {}).items():
        os.symlink(target, root / rel)
    if attrs:
        (root / ".gitattributes").write_text(attrs)
    subprocess.run(["git", "-C", str(root), "add", "-Af"], check=True)
    subprocess.run(GIT + ["-C", str(root), "commit", "-q", "-m", "x"], check=True)


def build(repo, out, *extra):
    cmd = [sys.executable, "-I", str(BUILD), "--repo", str(repo), "--out", str(out)]
    return subprocess.run(cmd + list(extra), capture_output=True, text=True)


class Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.td = Path(self._td.name)
        self.repo = self.td / "repo"
        self.out = self.td / "cand"

    def tearDown(self):
        self._td.cleanup()

    def go(self, files, *extra, **kw):
        make_repo(self.repo, files, **kw)
        return build(self.repo, self.out, "--no-checks", *extra)

    def no_leftover(self):
        self.assertFalse(self.out.exists(), "the candidate folder must not stay after a failure")
        self.assertEqual(sorted(p.name for p in self.td.iterdir() if p.name not in ("repo", "empty.txt")), [])


class Pruning(Base):
    def test_drops_held_back_and_keeps_the_rest(self):
        r = self.go({"keep/a.txt": "a\n", "notes/plan.md": "x\n", "ops/run.sh": "x\n", "ops/deep/one.sh": "x\n",
                     "live_one.rs": "x\n", LIST: "notes/plan.md\nops/\n*_one.rs  # glob\n"})
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertTrue((self.out / "keep/a.txt").exists())
        for gone in ("notes/plan.md", "ops/run.sh", "ops/deep/one.sh", "live_one.rs"):
            self.assertFalse((self.out / gone).exists(), gone)
        self.assertFalse((self.out / "ops").exists())
        n = subprocess.run(["git", "-C", str(self.out), "rev-list", "--count", "HEAD"], capture_output=True, text=True)
        self.assertEqual(n.stdout.strip(), "1")
        self.assertEqual(sorted(p.name for p in self.td.iterdir()), ["cand", "repo"])  # no OUT.held

    def test_hidden_file_and_hidden_folder(self):
        r = self.go({"a": "a\n", ".secret/x": "x\n", ".env": "x\n", LIST: ".secret/\n.env\n"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.out / ".secret").exists())
        self.assertFalse((self.out / ".env").exists())

    def test_unicode_names(self):
        r = self.go({"a": "a\n", "données/ñ.txt": "x\n", "naïve file.md": "x\n", LIST: "données/\nnaïve file.md\n"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.out / "données").exists())
        self.assertFalse((self.out / "naïve file.md").exists())

    def test_trailing_dot_name_is_matched_exactly(self):
        r = self.go({"a": "a\n", "docs/note.": "x\n", LIST: "docs/note.\n"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse((self.out / "docs").exists())


class FailsClosed(Base):
    def test_empty_list(self):
        r = self.go({"a": "a\n", LIST: ""})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no lines", str(r.stderr))
        self.no_leftover()

    def test_comment_only_list(self):
        r = self.go({"a": "a\n", LIST: "# nothing\n   \n# still nothing\n"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no lines", str(r.stderr))
        self.no_leftover()

    def test_missing_list(self):
        r = self.go({"a": "a\n"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not found", str(r.stderr))
        self.no_leftover()

    def test_list_argument_must_have_lines_too(self):
        empty = self.td / "empty.txt"
        empty.write_text("# c\n")
        r = self.go({"a": "a\n", LIST: "a\n"}, "--list", str(empty))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no lines", str(r.stderr))
        self.no_leftover()

    def test_a_line_that_takes_out_nothing_fails(self):
        r = self.go({"a": "a\n", "notes/p.md": "x\n", LIST: "notes/p.md\nnotes/typo.md\n"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("notes/typo.md", str(r.stderr))
        self.no_leftover()

    def test_wrong_case_fails_and_keeps_nothing(self):
        r = self.go({"a": "a\n", "notes/p.md": "x\n", LIST: "Notes/\n"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Notes/", str(r.stderr))
        self.no_leftover()

    def test_accept_dead_marks_a_line_on_purpose(self):
        r = self.go({"a": "a\n", "notes/p.md": "x\n",
                     LIST: "notes/p.md\nmoved/already.md  # accept-dead: moved on purpose\n"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("takes out nothing (accepted): moved/already.md", r.stdout)

    def test_symlink_to_a_file_is_refused(self):
        r = self.go({"a": "a\n", "internal/x": "x\n", LIST: "internal/\n"}, links={"public.txt": "internal/x"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("symlink", str(r.stderr))
        self.no_leftover()

    def test_symlink_to_a_folder_is_refused(self):
        r = self.go({"a": "a\n", "internal/x": "x\n", LIST: "internal\n"}, links={"public": "internal"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("symlink", str(r.stderr))
        self.no_leftover()

    def test_submodule_is_refused(self):
        make_repo(self.repo, {"a": "a\n", LIST: "a\n"})
        sha = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        subprocess.run(["git", "-C", str(self.repo), "update-index", "--add", "--cacheinfo", "160000,%s,vendor/sub" % sha], check=True)
        subprocess.run(GIT + ["-C", str(self.repo), "commit", "-q", "-m", "sub"], check=True)
        r = build(self.repo, self.out, "--no-checks")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("submodule", str(r.stderr))
        self.no_leftover()

    def test_export_ignore_is_refused(self):
        r = self.go({"a": "a\n", "skip.txt": "x\n", "notes/p.md": "x\n", LIST: "notes/p.md\n"}, attrs="skip.txt export-ignore\n")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("export", str(r.stderr))
        self.no_leftover()

    def test_existing_out_is_refused_and_left_alone(self):
        make_repo(self.repo, {"a": "a\n", LIST: "a\n"})
        self.out.mkdir()
        (self.out / "mine").write_text("keep\n")
        r = build(self.repo, self.out, "--no-checks")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--out exists", str(r.stderr))
        self.assertTrue((self.out / "mine").exists())

    def test_bad_rev(self):
        make_repo(self.repo, {"a": "a\n", LIST: "a\n"})
        r = subprocess.run([sys.executable, "-I", str(BUILD), "--repo", str(self.repo), "--out", str(self.out),
                            "--src=--evil", "--no-checks"], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not a revision", r.stderr)
        self.assertFalse(self.out.exists())


class Guarantees(Base):
    def test_accept_dead_set_in_the_real_list_is_the_eight_group_a_lines(self):
        real = HERE / "held-back-paths.txt"
        if not real.is_file():  # the public repo does not carry the list
            self.skipTest("no held-back list in this tree")
        import importlib.util
        spec = importlib.util.spec_from_file_location("b", BUILD)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        scanner = mod.load_module(SCANNER)
        _pats, dead_ok = mod.read_list(real, scanner)
        # The names are held back words, so the test holds their digest, not the names: eight lines
        # (the group-A files that already moved to the ops repo), sorted, joined by newlines.
        import hashlib
        self.assertEqual(len(dead_ok), 8)
        self.assertEqual(hashlib.sha256("\n".join(sorted(dead_ok)).encode()).hexdigest(),
                         "15dfee17c5528a8ef6168985ee319120febdb52110bbf28897890fdbe0e6f57b")

    def _tmp_env(self):
        tmp = self.td / "tmp"
        tmp.mkdir()
        return tmp, dict(os.environ, TMPDIR=str(tmp))

    def test_the_temp_folder_is_removed_after_a_failure_and_after_success(self):
        make_repo(self.repo, {"a": "a\n", "notes/p.md": "x\n", LIST: "notes/p.md\nnotes/typo.md\n"})
        tmp, env = self._tmp_env()
        r = subprocess.run([sys.executable, "-I", str(BUILD), "--repo", str(self.repo), "--out", str(self.out),
                            "--no-checks"], capture_output=True, text=True, env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(list(tmp.iterdir()), [])
        make_repo(self.td / "repo2", {"a": "a\n", "notes/p.md": "x\n", LIST: "notes/p.md\n"})
        r = subprocess.run([sys.executable, "-I", str(BUILD), "--repo", str(self.td / "repo2"),
                            "--out", str(self.td / "ok"), "--no-checks"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(list(tmp.iterdir()), [])

    def test_an_interrupt_removes_the_temp_folder_and_the_candidate(self):
        import importlib.util
        import tempfile as tf
        spec = importlib.util.spec_from_file_location("b2", BUILD)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        tmp, _env = self._tmp_env()

        def boom(a, work, out):
            out.mkdir()
            (out / "half").write_text("x")
            raise KeyboardInterrupt
        mod.build = boom
        old = tf.tempdir
        tf.tempdir = str(tmp)
        try:
            with self.assertRaises(KeyboardInterrupt):
                mod.main(["--repo", str(self.td), "--out", str(self.out), "--no-checks"])
        finally:
            tf.tempdir = old
        self.assertFalse(self.out.exists())
        self.assertEqual(list(tmp.iterdir()), [])

    def test_a_valid_looking_rev_that_does_not_exist_fails_clean(self):
        make_repo(self.repo, {"a": "a\n", LIST: "a\n"})
        r = subprocess.run([sys.executable, "-I", str(BUILD), "--repo", str(self.repo), "--out", str(self.out),
                            "--src=deadbeefdeadbeefdeadbeef", "--no-checks"], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("git ls-tree failed", r.stderr)
        self.assertFalse(self.out.exists())


class CrossReference(Base):
    """After the cut, a public workflow or script that still reads a moved path fails the run (R33 follow-up)."""

    LIST = ("notes/plan.md\nnotes/req.txt\nnotes/conf.json\nops/\nscripts/private-job.sh\n"
            ".github/workflows/private.yml\nscripts/ops/public_repo_settings.py\n")

    def base(self, extra, binary=None):
        files = {"keep/a.txt": "a\n", "notes/plan.md": "x\n", "notes/req.txt": "x\n", "notes/conf.json": "{}\n",
                 "ops/run.sh": "x\n", "scripts/private-job.sh": "x\n", "scripts/ops/public_repo_settings.py": "x\n",
                 ".github/workflows/private.yml": "on: push\n", LIST: self.LIST}
        files.update(extra)
        return files

    def fails(self, extra, *named, binary=None):
        """The run fails, names each (file:line names X) in `named`, and leaves nothing behind."""
        r = self.go(self.base(extra))
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        for n in named:
            self.assertIn("reads a moved path: " + n, r.stdout)
        self.assertIn("cross-reference: FAIL", r.stdout)
        self.no_leftover()
        shutil.rmtree(self.repo, ignore_errors=True)
        return r

    def passes(self, extra):
        r = self.go(self.base(extra))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("cross-reference: PASS", r.stdout)
        shutil.rmtree(self.repo, ignore_errors=True)
        shutil.rmtree(self.out, ignore_errors=True)
        return r

    def test_a_workflow_step_that_runs_a_moved_script_fails(self):
        self.fails({".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - run: bash scripts/private-job.sh\n"},
                   ".github/workflows/ci.yml:4 names scripts/private-job.sh")

    def test_the_repro_a_public_step_and_script_that_run_a_moved_ops_script_fail(self):
        r = self.fails({".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - run: python3 -I scripts/ops/public_repo_settings.py check\n",
                        "scripts/ci/reads-moved.sh": "#!/usr/bin/env bash\npython3 -I scripts/ops/public_repo_settings.py check\n"},
                       ".github/workflows/ci.yml:4 names scripts/ops/public_repo_settings.py",
                       "scripts/ci/reads-moved.sh:2 names scripts/ops/public_repo_settings.py")
        self.assertEqual(r.stdout.count("reads a moved path:"), 2)

    def test_a_workflow_that_names_a_moved_workflow_by_its_file_name_fails(self):
        self.fails({".github/workflows/ci.yml": "      - run: gh workflow run private.yml\n"},
                   ".github/workflows/ci.yml:1 names private.yml")

    def test_a_moved_text_or_json_file_read_by_a_workflow_fails_but_a_message_does_not(self):
        self.fails({".github/workflows/ci.yml": "      - run: pip install -r notes/req.txt\n"},
                   ".github/workflows/ci.yml:1 names notes/req.txt")
        self.fails({".github/workflows/ci.yml": "      - run: jq . notes/conf.json\n"}, ".github/workflows/ci.yml:1 names notes/conf.json")
        self.fails({"scripts/x.sh": "cat notes/plan.md\n"}, "scripts/x.sh:1 names notes/plan.md")
        r = self.go(self.base({"scripts/x.sh": "Fail \"see notes/plan.md for the steps\"\n"}))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_python_read_fails_across_lines_but_a_message_does_not(self):
        self.fails({"tools/x.py": "data = open('ops/run.sh').read()\n"}, "tools/x.py:1 names ops/run.sh")
        self.fails({"tools/y.py": "p = 'ops/run.sh'\ndata = open(p).read()\n"}, "tools/y.py:1 names ops/run.sh")
        r = self.go(self.base({"tools/z.py": "MESSAGE = 'see ops/run.sh'\nPATTERNS = ('ops/',)\n"}))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("link to fix later: tools/z.py:1", r.stdout)

    def test_other_runners_are_read_by_the_reader_not_the_file_type(self):
        self.fails({"Makefile": "all:\n\tbash scripts/private-job.sh\n"}, "Makefile:2 names scripts/private-job.sh")
        self.fails({"Dockerfile": "COPY scripts/private-job.sh /x\n"}, "Dockerfile:1 names scripts/private-job.sh")
        self.fails({"hooks/pre-push": "#!/bin/sh\nbash scripts/private-job.sh\n"}, "hooks/pre-push:2 names scripts/private-job.sh")
        self.fails({"web/package.json": '{"scripts": {"x": "node scripts/private-job.sh"}}\n'}, "web/package.json:1 names scripts/private-job.sh")

    def test_a_file_that_is_not_utf8_is_still_searched(self):
        self.fails({"tools/w.ps1": ("bash scripts/private-job.sh\r\n").encode("utf-16")}, "tools/w.ps1:")
        self.fails({"tools/l.sh": b"echo caf\xe9\nbash scripts/private-job.sh\n"}, "tools/l.sh:2 names scripts/private-job.sh")

    def test_backslashes_and_capitals_do_not_hide_a_path(self):
        self.fails({"tools/w.ps1": "& bash Scripts\\Private-Job.sh\r\n"}, "tools/w.ps1:1 names scripts/private-job.sh")

    def test_a_short_script_name_after_a_cd_is_found(self):
        self.fails({"tools/r.sh": "cd ops && ./run.sh\n"}, "tools/r.sh:1 names run.sh")

    def test_an_echo_does_not_hide_a_read_after_it(self):
        self.fails({"tools/e.sh": "echo go && bash scripts/private-job.sh\n"}, "tools/e.sh:1 names scripts/private-job.sh")

    def test_a_guard_must_enclose_the_read(self):
        guard = "if [ -f scripts/private-job.sh ]; then\n  bash scripts/private-job.sh\nfi\n"
        self.passes({"tools/g.sh": guard})
        self.passes({"tools/g.sh": "[ -f scripts/private-job.sh ] && bash scripts/private-job.sh\n"})
        self.passes({".github/workflows/ci.yml": "      - name: x\n        if: hashFiles('scripts/private-job.sh') != ''\n        run: bash scripts/private-job.sh\n"})
        self.fails({"tools/g.sh": "bash -e scripts/private-job.sh\n"}, "tools/g.sh:1 names scripts/private-job.sh")
        self.fails({"tools/g.sh": "node -e scripts/private-job.sh\n"}, "tools/g.sh:1")
        self.fails({"tools/g.sh": "if [ ! -f scripts/private-job.sh ]; then\n  bash scripts/private-job.sh\nfi\n"}, "tools/g.sh:")
        self.fails({"tools/g.sh": "[ -f scripts/private-job.sh ]\nbash scripts/private-job.sh\n"}, "tools/g.sh:2")
        self.fails({"tools/g.sh": "if [ -f scripts/private-job.sh ]; then\n  true\nfi\nbash scripts/private-job.sh\n"}, "tools/g.sh:4")
        self.fails({".github/workflows/ci.yml": "      - name: a\n        if: hashFiles('scripts/private-job.sh') != ''\n        run: echo a\n"
                    "      - name: b\n        run: bash scripts/private-job.sh\n"}, ".github/workflows/ci.yml:5")

    def test_every_name_on_a_line_is_judged(self):
        line = "if [ -f scripts/private-job.sh ]; then bash scripts/private-job.sh; cat notes/plan.md; fi\n"
        self.fails({"tools/m.sh": line}, "tools/m.sh:1 names notes/plan.md")

    def test_a_comment_and_a_plain_echo_pass(self):
        self.passes({"tools/c.sh": "# bash scripts/private-job.sh\necho scripts/private-job.sh is not here\n"})

    def test_a_doc_that_links_a_moved_note_is_listed_not_failed(self):
        r = self.go(self.base({"docs/a.md": "see [the plan](../notes/plan.md) and ops/run.sh\n"}))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("link to fix later: docs/a.md:1 names notes/plan.md", r.stdout)

    def test_nothing_removed_means_nothing_searched_and_fails(self):
        r = self.go({"a": "a\n", LIST: "ghost/file.txt  # accept-dead: not there\n"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no names to look for", r.stderr)
        self.no_leftover()

    def test_the_accept_file_takes_the_exact_line_and_nothing_else(self):
        line = "bash scripts/private-job.sh"
        acc = "# c\ntools/x.sh ||| scripts/private-job.sh ||| %s ||| 1 ||| a made-up fixture line\n" % line
        self.passes({"tools/x.sh": line + "\n", "scripts/publish-scan/xref-accept.txt": acc})
        self.fails({"tools/x.sh": line + " --now\n", "scripts/publish-scan/xref-accept.txt": acc},
                   "tools/x.sh:1 names scripts/private-job.sh")  # an edited line is not the accepted line
        self.fails({"tools/x.sh": line + "\n" + "bash scripts/private-job.sh --other\n",
                    "scripts/publish-scan/xref-accept.txt": acc}, "tools/x.sh:2")  # a second read is not accepted

    def test_the_accept_key_names_the_needle_and_the_count(self):
        both = "bash scripts/private-job.sh; cat notes/plan.md"
        one = "tools/x.sh ||| scripts/private-job.sh ||| %s ||| 1 ||| fixture\n" % both
        self.fails({"tools/x.sh": both + "\n", "scripts/publish-scan/xref-accept.txt": one}, "tools/x.sh:1 names notes/plan.md")
        two = one + "tools/x.sh ||| notes/plan.md ||| %s ||| 1 ||| fixture\n" % both
        self.passes({"tools/x.sh": both + "\n", "scripts/publish-scan/xref-accept.txt": two})
        self.fails({"tools/x.sh": both + "\n" + both + "\n", "scripts/publish-scan/xref-accept.txt": two},
                   "tools/x.sh:1 names scripts/private-job.sh")  # the same line twice is not the line once

    def test_an_elif_branch_is_not_guarded_but_an_elif_test_of_the_path_is(self):
        self.fails({"tools/g.sh": "if [ -f scripts/private-job.sh ]; then\n  :\nelif true; then\n  bash scripts/private-job.sh\nfi\n"},
                   "tools/g.sh:4")
        self.passes({"tools/g.sh": "if [ -f other.sh ]; then\n  :\nelif [ -f scripts/private-job.sh ]; then\n  bash scripts/private-job.sh\nfi\n"})

    def test_a_test_of_a_longer_path_does_not_guard_the_moved_one(self):
        self.fails({"tools/g.sh": "if [ -f other/scripts/private-job.sh ]; then\n  bash scripts/private-job.sh\nfi\n"}, "tools/g.sh:")
        self.passes({"tools/g.sh": "if [ -f ./scripts/private-job.sh ]; then\n  bash scripts/private-job.sh\nfi\n"})

    def test_a_second_test_with_and_keeps_the_guard_and_without_the_first_there_is_none(self):
        self.passes({"tools/g.sh": "if [ -f scripts/private-job.sh ] && [ -d build ]; then bash scripts/private-job.sh; fi\n"})
        self.passes({"tools/g.sh": "if [ -f scripts/private-job.sh ] && [ -d build ]; then\n  bash scripts/private-job.sh\nfi\n"})
        self.fails({"tools/g.sh": "if [ -d build ] && [ -x tool ]; then bash scripts/private-job.sh; fi\n"}, "tools/g.sh:1")

    def test_hashfiles_in_an_or_or_negated_is_not_a_guard(self):
        step = "      - name: x\n        if: %s\n        run: bash scripts/private-job.sh\n"
        for cond in ("always() || hashFiles('scripts/private-job.sh') != ''", "!(hashFiles('scripts/private-job.sh') != '')",
                     "!hashFiles('scripts/private-job.sh')"):
            self.fails({".github/workflows/ci.yml": step % cond}, ".github/workflows/ci.yml:")

    def test_a_workflow_input_in_every_common_spelling_fails(self):
        for body in ('          file: "notes/plan.md"\n', "          file: 'notes/plan.md'  # a comment\n",
                     "          paths: [notes/plan.md]\n", "          with: { file: notes/plan.md }\n",
                     "          - 'notes/plan.md'\n", "          - \"notes/plan.md\" # why\n"):
            self.fails({".github/workflows/ci.yml": "      - uses: actions/x@1\n        with:\n" + body},
                       ".github/workflows/ci.yml:3 names notes/plan.md")

    def test_a_description_that_names_a_moved_file_in_a_workflow_is_only_listed(self):
        r = self.go(self.base({".github/workflows/ci.yml": "      - name: x\n        description: see notes/plan.md for the steps\n"}))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_guard_text_inside_a_heredoc_is_not_told_apart_a_stated_limit(self):
        text = "cat > x.sh <<'EOF'\nif [ -f scripts/private-job.sh ]; then\nEOF\nbash scripts/private-job.sh\n"
        self.passes({"tools/h.sh": text})  # a known limit (builder notes): the heredoc line looks like a guard

    def test_a_binary_file_that_names_a_moved_path_is_listed_not_failed(self):
        r = self.go(self.base({"assets/x.bin": b"\x00\x01 scripts/private-job.sh \x02"}))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("link to fix later: assets/x.bin", r.stdout)

    def test_throw_require_is_not_a_message(self):
        self.fails({"tools/t.js": "throw require('./scripts/private-job.sh')\n"}, "tools/t.js:1 names scripts/private-job.sh")

    def test_an_accept_line_that_is_not_used_fails(self):
        acc = "tools/x.sh ||| scripts/private-job.sh ||| bash scripts/private-job.sh ||| 1 ||| fixture\n"
        self.fails({"tools/y.sh": "echo hi\n", "scripts/publish-scan/xref-accept.txt": acc},
                   "tools/x.sh:0 names (accept line not used: remove it) scripts/private-job.sh")

    def test_a_bad_accept_line_is_refused(self):
        for bad in ("tools/x.sh | scripts/private-job.sh | why\n",
                    "tools/x.sh ||| scripts/private-job.sh ||| bash scripts/private-job.sh ||| two ||| why\n",
                    "tools/x.sh ||| scripts/private-job.sh ||| bash scripts/private-job.sh ||| 1 |||  \n"):
            r = self.go(self.base({"tools/x.sh": "bash scripts/private-job.sh\n", "scripts/publish-scan/xref-accept.txt": bad}))
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("want `file ||| needle ||| exact line ||| times ||| reason`", r.stderr)
            self.no_leftover()
            shutil.rmtree(self.repo, ignore_errors=True)

    def test_a_guard_that_does_not_guard_is_refused(self):
        for text in ("if ! [ -f scripts/private-job.sh ]; then\n  bash scripts/private-job.sh\nfi\n",
                     "if ! [ -f scripts/private-job.sh ]; then bash scripts/private-job.sh; fi\n",
                     "if [ -f scripts/private-job.sh ] || true; then\n  bash scripts/private-job.sh\nfi\n",
                     "if [ -f scripts/private-job.sh ] || true; then bash scripts/private-job.sh; fi\n",
                     "if [ -f scripts/private-job.sh ]; then :; fi\nbash scripts/private-job.sh\n",
                     "bash scripts/private-job.sh; [ -f scripts/private-job.sh ] && :\n",
                     "[ -f scripts/private-job.sh ] && exit 0; bash scripts/private-job.sh\n",
                     "[ -f scripts/private-job.sh ] || bash scripts/private-job.sh\n"):
            self.fails({"tools/g.sh": text}, "tools/g.sh:")

    def test_the_guards_that_do_guard_pass(self):
        for text in ("if [ -f scripts/private-job.sh ]; then bash scripts/private-job.sh; fi\n",
                     "if [ -f scripts/private-job.sh ]\nthen\n  bash scripts/private-job.sh\nfi\n",
                     "if test -f scripts/private-job.sh; then\n  bash scripts/private-job.sh\nfi\n",
                     "[[ -f scripts/private-job.sh ]] && bash scripts/private-job.sh\n"):
            self.passes({"tools/g.sh": text})

    def test_hashfiles_must_be_the_same_path_and_non_empty(self):
        step = "      - name: x\n        if: %s\n        run: bash scripts/private-job.sh\n"
        self.passes({".github/workflows/ci.yml": step % "hashFiles('scripts/private-job.sh') != ''"})
        for cond in ("hashFiles('scripts/private-job.sh') == ''", "hashFiles('other/file.sh') != ''",
                     "hashFiles('scripts/private-job.sh') != '' || always()"):
            self.fails({".github/workflows/ci.yml": step % cond}, ".github/workflows/ci.yml:")

    def test_a_workflow_input_that_names_a_moved_file_fails(self):
        self.fails({".github/workflows/ci.yml": "      - uses: actions/x@1\n        with:\n          file: notes/plan.md\n"},
                   ".github/workflows/ci.yml:3 names notes/plan.md")
        self.fails({".github/workflows/ci.yml": "on:\n  push:\n    paths:\n      - notes/plan.md\n"},
                   ".github/workflows/ci.yml:4 names notes/plan.md")

    def test_a_message_that_reads_a_file_is_not_a_message(self):
        self.fails({"tools/t.ps1": "throw (Get-Content notes/plan.md)\r\n"}, "tools/t.ps1:1 names notes/plan.md")
        self.fails({"tools/t.ps1": "Write-Host $(Get-Content notes/plan.md)\r\n"}, "tools/t.ps1:1 names notes/plan.md")
        self.passes({"tools/t.ps1": "Fail \"see notes/plan.md for the steps\"\r\n"})

    def test_a_justfile_a_toml_and_a_dockerfile_data_file_fail(self):
        self.fails({"justfile": "build:\n    bash scripts/private-job.sh\n"}, "justfile:2 names scripts/private-job.sh")
        self.fails({"tools/b.toml": "run = \"scripts/private-job.sh\"\n"}, "tools/b.toml:1 names scripts/private-job.sh")
        self.fails({"Dockerfile": "FROM x\nCOPY notes/plan.md /app/\n"}, "Dockerfile:2 names notes/plan.md")

    def test_python_dash_f_is_not_a_guard_and_a_read_is_a_read(self):
        self.fails({"tools/p.sh": "python -f scripts/private-job.sh\n"}, "tools/p.sh:1 names scripts/private-job.sh")

    def test_a_text_file_that_is_not_utf8_fails_the_run_and_a_binary_is_left_alone(self):
        self.fails({"tools/odd.sh": b"echo caf\xe9\n"}, "tools/odd.sh:0 names (not valid UTF-8")
        self.passes({"assets/pic.png": b"\x89PNG\xff\xfe\x00junk\n"})

    def test_wide_text_in_every_byte_order_and_off_by_one_is_searched(self):
        text = "bash scripts/private-job.sh\n"
        for name, data in (("be.ps1", text.encode("utf-16-be")), ("le.ps1", text.encode("utf-16-le")),
                           ("w32.ps1", text.encode("utf-32")), ("w32be.ps1", text.encode("utf-32-be")),
                           ("w32le.ps1", text.encode("utf-32-le")), ("odd.ps1", b"x" + text.encode("utf-16-le")),
                           ("split.sh", b"bash\0 scripts/private-job.sh\n")):
            self.fails({"tools/" + name: data}, "tools/" + name + ":")

    def test_an_unreadable_file_fails(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("b3", BUILD)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        root = self.td / "tree"
        root.mkdir()
        (root / "x.sh").write_text("echo hi\n")
        (root / "x.sh").chmod(0)
        try:
            if os.access(root / "x.sh", os.R_OK):
                self.skipTest("running as a user who can read a mode 0 file")
            failures, _docs, _n = mod.cross_reference(str(root), ["notes/plan.md"], {})
            self.assertEqual([f[2] for f in failures], ["(unreadable file)"])
        finally:
            (root / "x.sh").chmod(0o600)

    def test_known_limits_a_split_path_and_a_dotted_import_are_not_seen(self):
        # Stated in the builder's notes: these pass, on purpose of the text search, and are not claimed.
        self.passes({"tools/s.py": "p = 'scripts/' + 'private-job.sh'\n", "tools/i.py": "import scripts.private_job\n"})


class WithChecks(Base):
    """The checks-on path, with small stand-ins for the files only the workshop has."""

    def files(self, extra=None):
        base = {
            "README.md": "# demo\n", "keep/a.txt": "a\n", "notes/plan.md": "private\n",
            LIST: "notes/plan.md\nscripts/publish-scan/words.txt\nscripts/publish-scan/extra-words.txt\nscripts/publish-scan/publish_scan.py\n",
            "scripts/publish-scan/words.txt": "machine_name | review | i | \\bzorbo-pc\\b | test\n",
            "scripts/publish-scan/extra-words.txt": "",
            "scripts/publish-scan/allow.txt": "",
            "scripts/sync/embargo.txt": "",
            "scripts/ops/front_page_check.py": "import sys\nsys.exit(0)\n",
        }
        base.update(extra or {})
        return base

    def prepare(self, files):
        make_repo(self.repo, files)
        (self.repo / "scripts/ci").mkdir(parents=True, exist_ok=True)
        shutil.copy(PUBLIC_CHECK, self.repo / "scripts/ci/public_repo_check.py")
        subprocess.run(["git", "-C", str(self.repo), "add", "-Af"], check=True)
        subprocess.run(GIT + ["-C", str(self.repo), "commit", "-q", "-m", "y"], check=True)

    def test_all_three_checks_pass_on_a_clean_tree(self):
        self.prepare(self.files())
        r = build(self.repo, self.out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for label in ("publish scan: PASS", "front page check: PASS", "public repo check: PASS", "RESULT: PASS"):
            self.assertIn(label, r.stdout)
        self.assertTrue((self.out / "keep/a.txt").exists())
        self.assertFalse((self.out / "notes").exists())

    def test_a_scan_finding_fails_the_run_and_deletes_the_candidate(self):
        self.prepare(self.files({"keep/b.txt": "ran on zorbo-pc\n"}))
        r = build(self.repo, self.out)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("publish scan: FAIL", r.stdout)
        self.assertIn("RESULT: FAIL", r.stdout)
        self.assertFalse(self.out.exists())

    def test_a_failing_front_page_check_fails_the_run(self):
        self.prepare(self.files({"scripts/ops/front_page_check.py": "import sys\nsys.exit(1)\n"}))
        r = build(self.repo, self.out)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("front page check: FAIL", r.stdout)
        self.assertFalse(self.out.exists())

    def test_the_scan_findings_are_kept_only_on_request(self):
        self.prepare(self.files())
        keep = self.td / "scan.json"
        r = build(self.repo, self.out, "--scan-json", str(keep))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(keep.exists())

    def test_the_checks_do_not_see_the_callers_environment(self):
        probe = ("import os, sys\nsys.exit(1 if 'R33_SECRET_PROBE' in os.environ else 0)\n")
        self.prepare(self.files({"scripts/ops/front_page_check.py": probe}))
        env = dict(os.environ, R33_SECRET_PROBE="x")
        r = subprocess.run([sys.executable, "-I", str(BUILD), "--repo", str(self.repo), "--out", str(self.out)],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
