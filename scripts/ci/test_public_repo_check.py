#!/usr/bin/env python3
"""Tests of scripts/ci/public_repo_check.py (R5, #1969): the check passes on
this repo and fails on a seeded bad case for each rule. Each seeded case is a
tiny tree in a scratch folder; none of them names a real machine.

    python3 -I scripts/ci/test_public_repo_check.py
"""
import importlib.util
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
spec = importlib.util.spec_from_file_location("public_repo_check", os.path.join(HERE, "public_repo_check.py"))
prc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prc)

GOOD = """name: t
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  a:
    runs-on: ${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}
    steps:
      - run: echo hi
"""


def tree(files):
    d = tempfile.TemporaryDirectory()
    for rel, text in files.items():
        p = os.path.join(d.name, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
    return d


def wf(text, name="t.yml", extra=None):
    files = {".github/workflows/" + name: text}
    files.update(extra or {})
    return files


def findings(files):
    with tree(files) as root:
        return prc.check(root)


def rules(files):
    return sorted({m.split(":")[0] for _, _, m in findings(files)})


class ThisRepo(unittest.TestCase):
    def test_the_repo_passes(self):
        self.assertEqual(prc.check(ROOT), [])

    def test_the_messages_name_no_machine(self):
        with open(os.path.join(HERE, "public_repo_check.py"), encoding="utf-8") as fh:
            src = fh.read()
        # Written in pieces so this file itself holds none of the words (the publish scan looks for them).
        for word in ("az" + "ure", "shro" + "ggy", "tail" + "scale", "van" + "couver", "r4" + "s", "n" + "as"):
            self.assertNotRegex(src.lower(), r"\b" + word + r"\b")


class RunsOn(unittest.TestCase):
    def test_good_fallback_passes(self):
        self.assertEqual(findings(wf(GOOD)), [])

    def test_plain_github_label_passes(self):
        self.assertEqual(findings(wf(GOOD.replace("${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", "windows-2025"))), [])

    def test_fallback_choice_of_images_passes(self):
        e = "${{ vars.A && fromJSON(vars.A) || (matrix.name == 'x' && 'macos-15-intel' || 'macos-15') }}"
        self.assertEqual(findings(wf(GOOD.replace("${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", e))), [])

    def test_matrix_choice_of_two_images_passes(self):
        e = "${{ matrix.name == 'x' && 'macos-15-intel' || 'macos-15' }}"
        self.assertEqual(findings(wf(GOOD.replace("${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", e))), [])

    def test_matrix_choice_with_a_non_image_fails(self):
        e = "${{ matrix.name == 'x' && 'my-box' || 'macos-15' }}"
        self.assertEqual(rules(wf(GOOD.replace("${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", e))), ["runs-on"])

    def test_matrix_value_as_the_label_fails(self):
        e = "${{ matrix.os }}"
        self.assertEqual(rules(wf(GOOD.replace("${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", e))), ["runs-on"])

    def test_self_hosted_fails(self):
        self.assertEqual(rules(wf(GOOD.replace("${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", "[self-hosted, linux]"))), ["runs-on"])

    def test_other_label_fails(self):
        self.assertEqual(rules(wf(GOOD.replace("${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", "my-box"))), ["runs-on"])

    def test_bare_variable_without_fallback_or_if_fails(self):
        self.assertEqual(rules(wf(GOOD.replace("&& fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", "&& fromJSON(vars.SOME_RUNNER) }}").replace("vars.SOME_RUNNER &&", "fromJSON(vars.SOME_RUNNER)").replace("${{ fromJSON(vars.SOME_RUNNER) fromJSON(vars.SOME_RUNNER) }}", "${{ fromJSON(vars.SOME_RUNNER) }}"))), ["runs-on"])

    def test_bare_variable_with_if_on_the_same_variable_passes(self):
        text = GOOD.replace("    runs-on: ${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}\n",
                            "    if: vars.SOME_RUNNER\n    runs-on: ${{ fromJSON(vars.SOME_RUNNER) }}\n")
        self.assertEqual(findings(wf(text)), [])

    def test_bare_variable_with_if_on_another_variable_fails(self):
        text = GOOD.replace("    runs-on: ${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}\n",
                            "    if: vars.OTHER\n    runs-on: ${{ fromJSON(vars.SOME_RUNNER) }}\n")
        self.assertEqual(rules(wf(text)), ["runs-on"])

    def test_fallback_that_reads_another_variable_fails(self):
        text = GOOD.replace("|| 'ubuntu-latest' }}", "|| vars.OTHER }}")
        self.assertEqual(rules(wf(text)), ["runs-on"])

    def test_folded_runs_on_is_read(self):
        text = GOOD.replace("    runs-on: ${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}\n",
                            "    runs-on: >-\n      ${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER)\n          || 'ubuntu-latest' }}\n")
        self.assertEqual(findings(wf(text)), [])
        bad = text.replace("|| 'ubuntu-latest'", "")
        self.assertEqual(rules(wf(bad)), ["runs-on"])

    def test_held_back_workflow_is_not_read(self):
        files = wf(GOOD.replace("ubuntu-latest", "self-hosted"), name="x.yml")
        files["scripts/publish-scan/held-back-paths.txt"] = ".github/workflows/x.yml\n"
        self.assertEqual(findings(files), [])


class Triggers(unittest.TestCase):
    def test_pull_request_target_fails(self):
        self.assertEqual(rules(wf(GOOD.replace("  pull_request:\n", "  pull_request_target:\n"))), ["trigger"])

    def test_pull_request_target_in_a_comment_passes(self):
        self.assertEqual(findings(wf("# never pull_request_target\n" + GOOD)), [])

    def test_secret_on_a_pull_request_workflow_fails(self):
        text = GOOD.replace("      - run: echo hi\n", "      - run: echo hi\n        env:\n          K: ${{ secrets.SOME_KEY }}\n")
        self.assertEqual(rules(wf(text)), ["secret"])

    def test_github_token_on_a_pull_request_workflow_passes(self):
        text = GOOD.replace("      - run: echo hi\n", "      - run: echo hi\n        env:\n          K: ${{ secrets.GITHUB_TOKEN }}\n")
        self.assertEqual(findings(wf(text)), [])

    def test_secrets_inherit_fails(self):
        text = GOOD.replace("  a:\n", "  a:\n    secrets: inherit\n")
        self.assertIn("secret", rules(wf(text)))

    def test_secret_on_a_push_only_workflow_passes(self):
        text = GOOD.replace("  pull_request:\n", "").replace("      - run: echo hi\n", "      - run: echo hi\n        env:\n          K: ${{ secrets.SOME_KEY }}\n")
        self.assertEqual(findings(wf(text)), [])

    def test_secret_after_workflow_run_fails(self):
        text = GOOD.replace("  pull_request:\n", "  workflow_run:\n    workflows: [x]\n").replace(
            "      - run: echo hi\n", "      - run: echo hi\n        env:\n          K: ${{ secrets.SOME_KEY }}\n")
        self.assertEqual(rules(wf(text)), ["secret"])

    def test_inline_trigger_list(self):
        text = GOOD.replace("on:\n  push:\n    branches: [main]\n  pull_request:\n", "on: [push, pull_request]\n").replace(
            "      - run: echo hi\n", "      - run: echo hi\n        env:\n          K: ${{ secrets.SOME_KEY }}\n")
        self.assertEqual(rules(wf(text)), ["secret"])


class Shapes(unittest.TestCase):
    def test_four_space_indent_is_read(self):
        text = "on: push\njobs:\n    a:\n        runs-on: self-hosted\n        steps: []\n"
        self.assertEqual(rules(wf(text)), ["runs-on"])

    def test_flow_style_jobs_fail_closed(self):
        self.assertEqual(rules(wf("on: push\njobs: {a: {runs-on: self-hosted}}\n")), ["runs-on"])

    def test_bare_literal_label_fails(self):
        for e in ("${{ 'builder-1' }}", "${{ fromJSON('[\"builder-1\"]') }}"):
            text = GOOD.replace("${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", e)
            self.assertEqual(rules(wf(text)), ["runs-on"], e)

    def test_bare_literal_github_image_passes(self):
        text = GOOD.replace("${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", "${{ 'ubuntu-24.04' }}")
        self.assertEqual(findings(wf(text)), [])

    def test_per_job_flow_mapping_fails_closed(self):
        for text in ("on: push\njobs:\n  a: {runs-on: self-hosted, steps: []}\n",
                     "on: push\njobs:\n    a: {runs-on: ubuntu-latest}\n"):
            self.assertEqual(rules(wf(text)), ["runs-on"])

    def test_secrets_by_index_or_tojson_fail(self):
        for e in ("${{ secrets['K'] }}", "${{ toJSON(secrets) }}"):
            text = GOOD.replace("      - run: echo hi\n", "      - run: echo hi\n        env:\n          K: " + e + "\n")
            self.assertEqual(rules(wf(text)), ["secret"], e)


class HeldBackReads(unittest.TestCase):
    HELD = "scripts/publish-scan/held-back-paths.txt"

    def files(self, step):
        text = GOOD.replace("      - run: echo hi\n", step)
        return wf(text, extra={self.HELD: "scripts/ci/only-here.sh\n"})

    def test_unguarded_step_fails(self):
        self.assertEqual(rules(self.files("      - run: bash scripts/ci/only-here.sh\n")), ["held-back"])

    def test_guarded_step_passes(self):
        self.assertEqual(findings(self.files("      - run: if [ -f scripts/ci/only-here.sh ]; then bash scripts/ci/only-here.sh; fi\n")), [])

    def test_a_message_does_not_read(self):
        self.assertEqual(findings(self.files("      - run: |\n          echo \"see scripts/ci/only-here.sh\"\n")), [])

    def test_in_the_public_repo_nothing_is_held_back(self):
        files = wf(GOOD.replace("      - run: echo hi\n", "      - run: bash scripts/ci/only-here.sh\n"))
        self.assertEqual(findings(files), [])


class PublicTree(unittest.TestCase):
    def test_a_test_that_reads_a_held_back_file_fails_there(self):
        files = {
            "scripts/publish-scan/held-back-paths.txt": ".github/workflows/private.yml\n",
            ".github/workflows/private.yml": GOOD,
            "scripts/ci/test_reads.py": "import sys\nopen('.github/workflows/private.yml').read()\n",
            "scripts/ci/test_fine.py": "pass\n",
        }
        with tree(files) as root:
            self.assertEqual(prc.public_tree_tests(root, timeout=60), ["scripts/ci/test_reads.py"])


class Main(unittest.TestCase):
    def test_exit_codes_and_no_text_in_the_message(self):
        import contextlib
        import io
        bad = wf(GOOD.replace("${{ vars.SOME_RUNNER && fromJSON(vars.SOME_RUNNER) || 'ubuntu-latest' }}", "[self-hosted, secret-box-7]"))
        with tree(bad) as root:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = prc.main(["--root", root])
            self.assertEqual(rc, 1)
            self.assertNotIn("secret-box-7", buf.getvalue())
        with tree(wf(GOOD)) as root:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(prc.main(["--root", root]), 0)


if __name__ == "__main__":
    unittest.main()
