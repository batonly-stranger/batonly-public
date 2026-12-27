#!/usr/bin/env python3
"""C98 (#1813): fewer merge conflicts in docs/dev/connector.md and
docs/security/threat-model.md, without splitting them.

Checks scripts/docs/sort_rows.py's new lists (the Lookups list and the list
under What happens to one task in connector.md, kept line for line; the
tables under Threats by component in threat-model.md, in ID order) and
scripts/docs/long_bullets.py (a bullet or paragraph of connector.md over
2,000 characters that a pull request changed fails; an untouched one does
not), on made-up text and on copies of the docs, and that
scripts/ci/order-checks.py runs both.

Run: python3 -I scripts/ci/test_doc_lists.py (standard library only).
"""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SR = load("scripts/docs/sort_rows.py", "sort_rows")
LB = load("scripts/docs/long_bullets.py", "long_bullets")
DOCS = ("docs/dev/ui-contract.md", "docs/dev/connector.md", "docs/dev/guard.md", "docs/security/threat-model.md")


def copy_root():
    """A temporary root holding the two scripts, the pins and the docs they
    read, laid out as in the repository."""
    d = Path(tempfile.mkdtemp(prefix="doc-lists-"))
    for rel in ("scripts/docs/sort_rows.py", "scripts/docs/long_bullets.py", "scripts/docs/long_bullets.txt") + DOCS:
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, d / rel)
    return d


def run(root, script, *args):
    return subprocess.run([sys.executable, "-I", str(root / "scripts" / "docs" / script), *args],
                          capture_output=True, text=True, timeout=60)


class SortedListsKeepTheirLines(unittest.TestCase):
    LIST = [
        "## What happens",
        "",
        "1. A numbered step is not the list.",
        "",
        "- **OpenClaw:** first. Two sentences.",
        "- **Hermes** (#204): second.",
        "",
        "  **Across a restart** it goes with Hermes.",
        "",
        "After the list.",
    ]

    def test_a_bullet_moves_with_its_indented_paragraph(self):
        lines = list(self.LIST)
        before = SR.sort_bullets(lines, "## What happens", "label", reflow=False)
        self.assertEqual(before, ["OpenClaw:", "Hermes"])
        self.assertEqual(lines[4:8], [
            "- **Hermes** (#204): second.",
            "",
            "  **Across a restart** it goes with Hermes.",
            "- **OpenClaw:** first. Two sentences.",
        ])
        self.assertEqual(lines[8:], ["", "After the list."])
        # Only the order changes: every line is still there as it was.
        self.assertEqual(sorted(lines), sorted(self.LIST))

    def test_sorted_it_stays(self):
        lines = list(self.LIST)
        SR.sort_bullets(lines, "## What happens", "label", reflow=False)
        again = list(lines)
        self.assertEqual(SR.sort_bullets(again, "## What happens", "label", reflow=False), ["Hermes", "OpenClaw:"])
        self.assertEqual(again, lines)

    def test_a_child_after_a_blank_line_moves_with_its_parent(self):
        lines = ["## S", "", "- **B** two.", "- **A** one.", "", "  - child of A", "", "End."]
        SR.sort_bullets(lines, "## S", "label", reflow=False)
        self.assertEqual(lines[2:6], ["- **A** one.", "", "  - child of A", "- **B** two."])

    def test_a_loose_list_is_refused_not_sorted_in_part(self):
        lines = ["## S", "", "- **B** two.", "", "- **A** one.", "", "End."]
        with self.assertRaises(SystemExit):
            SR.sort_bullets(lines, "## S", "label", reflow=False)

    def test_the_new_lists_are_configured_without_reflow(self):
        want = {
            ("docs/dev/connector.md", "### Lookups: the lookup tool for the shared agent (C62)"),
            ("docs/dev/connector.md", "## What happens to one task"),
        }
        got = {(f, h) for f, h, _, reflow in SR.BULLETS if not reflow}
        self.assertEqual(got, want)
        self.assertIn(("docs/dev/connector.md", "### Switching skills on (Phase 2D, C19)", "label", True), SR.BULLETS)
        self.assertEqual(SR.ID_TABLES, [("docs/security/threat-model.md", "## Threats by component")])


class TablesInIdOrder(unittest.TestCase):
    HEAD = "| ID | Threat |"
    SEP = "| --- | --- |"

    def doc(self, *tables):
        lines = ["## Threats by component", ""]
        for name, rows in tables:
            lines += [f"### {name}", "", self.HEAD, self.SEP, *rows, ""]
        return lines + ["## Next", "", self.HEAD, self.SEP, "| ZZ-2 | x |", "| ZZ-1 | y |"]

    def test_numbers_compare_as_numbers(self):
        lines = self.doc(("A", ["| RT-2 | b |", "| RT-10 | c |", "| RT-1 | a |"]))
        before = SR.sort_id_tables(lines, "## Threats by component")
        self.assertEqual(before, [["RT-2", "RT-10", "RT-1"]])
        self.assertEqual(lines[6:9], ["| RT-1 | a |", "| RT-2 | b |", "| RT-10 | c |"])
        # A table under the next `##` heading is not touched.
        self.assertEqual(lines[-2:], ["| ZZ-2 | x |", "| ZZ-1 | y |"])

    def test_each_table_on_its_own(self):
        lines = self.doc(("A", ["| CN-1 | a |", "| CN-19 | b |"]), ("B", ["| AP-1 | a |", "| AP-8 | b |"]))
        self.assertEqual(SR.sort_id_tables(lines, "## Threats by component"),
                         [["CN-1", "CN-19"], ["AP-1", "AP-8"]])

    def test_alignment_colons_and_code_blocks(self):
        lines = ["## Threats by component", "", "### A", "",
                 "| ID | Threat |", "|:---|  :---:  |", "| RT-3 | c |", "| RT-1 | a |", "",
                 "```sh", "# a comment, not a heading", "```", "",
                 "| Command | What |", "| --- | --- |", "| zz | not an ID table |", "| aa | b |", "",
                 "### B", "", "| ID | Threat |", "| --- | --- |", "| CN-2 | b |", "| CN-1 | a |"]
        before = SR.sort_id_tables(lines, "## Threats by component")
        # Both ID tables, past the code block's `#` line; the other table
        # is left as it is.
        self.assertEqual(before, [["RT-3", "RT-1"], ["CN-2", "CN-1"]])
        self.assertEqual(lines[6:8], ["| RT-1 | a |", "| RT-3 | c |"])
        self.assertEqual(lines[15:17], ["| zz | not an ID table |", "| aa | b |"])

    def test_a_row_without_a_leading_bar_is_refused(self):
        lines = self.doc(("A", ["| RT-1 | a |", "RT-2 | b |", "| RT-3 | c |"]))
        with self.assertRaises(SystemExit):
            SR.sort_id_tables(lines, "## Threats by component")

    def test_a_row_without_an_id_fails(self):
        lines = self.doc(("A", ["| RT-1 | a |", "| oops | b |"]))
        with self.assertRaises(SystemExit):
            SR.sort_id_tables(lines, "## Threats by component")


class TheDocsAsTheyAre(unittest.TestCase):
    def test_sort_rows_check_passes(self):
        r = run(ROOT, "sort_rows.py", "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_swapped_lookups_bullet_fails_on_a_copy(self):
        d = copy_root()
        try:
            p = d / "docs/dev/connector.md"
            lines = p.read_text(encoding="utf-8").split("\n")
            at = lines.index("### Lookups: the lookup tool for the shared agent (C62)")
            first = next(i for i in range(at, len(lines)) if lines[i].startswith("- "))
            lines[first], lines[first + 1] = lines[first + 1], lines[first]
            p.write_text("\n".join(lines), encoding="utf-8")
            r = run(d, "sort_rows.py", "--check")
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("the list under '### Lookups", r.stdout)
            # sort_rows.py puts it back.
            self.assertEqual(run(d, "sort_rows.py").returncode, 0)
            self.assertEqual(p.read_text(encoding="utf-8"), (ROOT / "docs/dev/connector.md").read_text(encoding="utf-8"))
        finally:
            shutil.rmtree(d)

    def test_a_threat_row_out_of_order_fails_on_a_copy(self):
        d = copy_root()
        try:
            p = d / "docs/security/threat-model.md"
            lines = p.read_text(encoding="utf-8").split("\n")
            i = next(i for i, l in enumerate(lines) if l.startswith("| CN-2 |"))
            lines[i], lines[i + 1] = lines[i + 1], lines[i]
            p.write_text("\n".join(lines), encoding="utf-8")
            r = run(d, "sort_rows.py", "--check")
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("a table under '## Threats by component'", r.stdout)
        finally:
            shutil.rmtree(d)


class LongBullets(unittest.TestCase):
    LONG = "word " * 450  # 2,250 characters

    def test_what_counts(self):
        text = "\n".join([
            "# Heading " + self.LONG,
            "",
            "- **A bullet** " + self.LONG,
            "  goes on here.",
            "  - **Inside** its own.",
            "",
            "A paragraph",
            "on two lines.",
            "",
            "| a table row | " + self.LONG + " |",
            "```",
            "code " + self.LONG,
            "```",
            "1. A numbered one.",
        ])
        got = [(n, w[:14]) for n, w in LB.units(text)]
        self.assertEqual(got, [(3, "- **A bullet**"), (5, "- **Inside** i"), (7, "A paragraph on"), (14, "1. A numbered ")])
        self.assertTrue(LB.units(text)[0][1].endswith("goes on here."))

    def test_a_wrapped_line_that_starts_like_a_reference_stays_in_its_bullet(self):
        one = "- **A** see the change (\n  #1495) and the table\n  | here, then the end."
        self.assertEqual([w for _, w in LB.units(one)], ["- **A** see the change ( #1495) and the table | here, then the end."])
        # A heading (`#` and a space) does end a paragraph.
        self.assertEqual(len(LB.units("A paragraph.\n## Heading\nAnother.")), 2)

    def test_a_longer_fence_holds_a_shorter_one(self):
        text = "````md\n```\n- **Not** a bullet\n```\n````\n- **A** bullet."
        self.assertEqual([w for _, w in LB.units(text)], ["- **A** bullet."])

    def test_untouched_passes_changed_fails_reflowed_passes(self):
        text = "Intro.\n\n- **Long** " + self.LONG.strip() + "\n"
        (n, words), = [u for u in LB.units(text) if len(u[1]) > LB.LIMIT]
        pins = [LB.pin_of(words)]
        self.assertEqual(LB.judge(text, pins), ([(3, len(words), True)], []))
        # A changed word: not pinned any more.
        changed = text.replace("word word", "word ward", 1)
        self.assertEqual(LB.judge(changed, pins)[0], [(3, len(words), False)])
        # The same words on more lines (sort_rows.py's one sentence per
        # line): still the same.
        reflowed = text.replace("word word ", "word\n  word ", 3)
        self.assertEqual(LB.judge(reflowed, pins)[0][0][2], True)

    def test_a_cut_bullet_needs_no_pin_and_leaves_its_old_one_counted(self):
        text = "- **Long** " + self.LONG.strip() + "\n"
        pins = [LB.pin_of(LB.units(text)[0][1])]
        cut = "- **Long** " + ("word " * 200).strip() + "\n- **Rest** " + ("word " * 200).strip() + "\n"
        self.assertEqual(LB.judge(cut, pins), ([], pins))

    def test_the_doc_passes_and_every_pin_is_present(self):
        doc = (ROOT / LB.DOC).read_text(encoding="utf-8")
        pins = LB.read_pins(ROOT / LB.PINS)
        long, stale = LB.judge(doc, pins)
        self.assertEqual([x for x in long if not x[2]], [])
        self.assertEqual(stale, [])
        self.assertEqual(len(pins), len(set(pins)))

    def test_a_longer_pinned_bullet_fails_on_a_copy_and_says_how_many_are_left(self):
        d = copy_root()
        try:
            r = run(d, "long_bullets.py", "--check")
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertRegex(r.stdout, r"connector\.md: \d+ bullets and paragraphs over 2,000 characters left")
            p = d / "docs/dev/connector.md"
            text = p.read_text(encoding="utf-8")
            n, words = next(u for u in LB.units(text) if len(u[1]) > LB.LIMIT)
            lines = text.split("\n")
            lines[n - 1] += " One more sentence."
            p.write_text("\n".join(lines), encoding="utf-8")
            r = run(d, "long_bullets.py", "--check")
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn(f"connector.md line {n}:", r.stdout)
            self.assertIn("cut it into bullets of 2,000 characters or less", r.stdout)
            # Without --check it only reports.
            self.assertEqual(run(d, "long_bullets.py").returncode, 0)
        finally:
            shutil.rmtree(d)

    def test_update_only_removes_pins(self):
        d = copy_root()
        try:
            pins = d / "scripts/docs/long_bullets.txt"
            pins.write_text(pins.read_text(encoding="utf-8") + "0000000000000000 1 gone\n", encoding="utf-8")
            r = run(d, "long_bullets.py", "--check")
            self.assertEqual(r.returncode, 0)
            self.assertIn("1 pins of cut bullets left over", r.stdout)
            run(d, "long_bullets.py", "--update")
            self.assertNotIn("0000000000000000", pins.read_text(encoding="utf-8"))
            self.assertEqual(LB.read_pins(pins), LB.read_pins(ROOT / LB.PINS))
        finally:
            shutil.rmtree(d)


class TheChecksRunOnEveryPullRequest(unittest.TestCase):
    def test_order_checks_runs_both(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/ci/order-checks.py")],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ok   scripts/docs/sort_rows.py --check", r.stdout)
        self.assertIn("ok   scripts/docs/long_bullets.py --check", r.stdout)
        self.assertRegex(r.stdout, r"bullets and paragraphs over 2,000 characters left")

    def test_the_docs_say_how_to_add(self):
        for doc in ("docs/dev/connector.md", "docs/security/threat-model.md"):
            text = (ROOT / doc).read_text(encoding="utf-8")
            self.assertIn("**How to add to this doc (C98, #1813).**", text, doc)
            self.assertIn("python3 -I scripts/ci/order-checks.py", text, doc)
        self.assertIn("A new threat row goes in its component's table, in ID order.",
                      (ROOT / "docs/security/threat-model.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
