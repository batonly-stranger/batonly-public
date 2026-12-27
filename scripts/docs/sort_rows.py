#!/usr/bin/env python3
"""Put the shared doc lists in their fixed order, word for word.

Run: python3 -I scripts/docs/sort_rows.py [--check]

Several lists in the docs get a new row or bullet from nearly every pull
request. Kept in order of arrival, two pull requests both append at the end
and conflict. Kept sorted, each new entry goes at its own place. This script
sorts them and checks that every sentence of each file is still there,
unchanged (only the order of rows and bullets, and line breaks inside a
bullet, change).

After a merge conflict in one of these lists: take either side's list, add
the other side's new rows or bullets anywhere in it, and run this script.

With --check it changes nothing and fails if a list is out of order. The
Rust tests check the same order (`the_*_are_sorted` tests named in the
docs).

Standard library only.
"""

import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# (file, the header row of the table): its body rows are sorted by their
# first cell, in byte order.
TABLES = [
    ("docs/dev/ui-contract.md", "| Command | Arguments | Returns | Journey |"),
    ("docs/dev/ui-contract.md", "| Op | Dialog? | The dialog is built from, or why not |"),
    (
        "docs/dev/ui-contract.md",
        "| Method | Kind | Feature group | Proving tests (names) | Desktop caller "
        "| Live evidence | Status |",
    ),
    ("docs/dev/connector.md", "| Operation | Ask | Issue | Window |"),
]

# (file, the heading of the section, the key, reflow): its first list is
# sorted in byte order of the key. "label": a bullet's `**label**`;
# "code": a bullet's first `code` span. With reflow, each bullet is put one
# sentence per line; without it, each bullet keeps its own lines (an
# indented paragraph after a blank line included) and only their order
# changes (C98, #1813: the lists Rust tests read line by line).
BULLETS = [
    ("docs/dev/connector.md", "### Switching skills on (Phase 2D, C19)", "label", True),
    ("docs/dev/connector.md", "### Lookups: the lookup tool for the shared agent (C62)", "label", False),
    ("docs/dev/connector.md", "## What happens to one task", "label", False),
    ("docs/dev/guard.md", "### `sharing` in detail", "code", True),
]

# (file, the heading of the section): every table under it, up to the next
# heading of the same or a higher level, has its body rows in order of
# their ID (`RT-2` before `RT-10`): the prefix, then the number (C98).
ID_TABLES = [
    ("docs/security/threat-model.md", "## Threats by component"),
]
ID_CELL = re.compile(r"\A([A-Z][A-Z0-9]*)-(\d+)\Z")
# A table's separator row, alignment colons and spaces allowed.
TABLE_SEP = re.compile(r"\A\|?(\s*:?-+:?\s*\|)+\s*:?-*:?\s*\Z")
HEADING = re.compile(r"\A(#{1,6})\s")

# A line break goes only after a sentence's full stop, before a capital,
# a backtick, a bold mark, a quote or a bracket, and never inside bold, a
# quote, a code span or brackets.
SENTENCE_END = re.compile(r'(?<=[.!?])\s+(?=[A-Z`*"(\[])')
# A line that starts like this would become a block of its own in Markdown.
BLOCK_START = re.compile(r"^(?:[-*+] |#|>|\d+[.)] |\||=+\s*$|-+\s*$)")


def first_cell(row):
    return row.strip().strip("|").split(" | ")[0].strip()


def sort_table(lines, header):
    """Sort the body rows of the table under `header`, in place."""
    at = [i for i, l in enumerate(lines) if l.strip() == header.strip()]
    if len(at) != 1:
        raise SystemExit(f"want one table with the header {header!r}, found {len(at)}")
    start = at[0] + 2  # header, separator
    end = start
    while end < len(lines) and lines[end].startswith("|"):
        end += 1
    body = lines[start:end]
    lines[start:end] = sorted(body, key=first_cell)
    return [first_cell(r) for r in body]


def bullet_label(item):
    m = re.match(r"- \*\*(.+?)\*\*", item)
    if not m:
        raise SystemExit(f"a bullet without a **label**: {item[:80]!r}")
    return m.group(1)


def bullet_code(item):
    m = re.match(r"- `([^`]+)`", item)
    if not m:
        raise SystemExit(f"a bullet that does not start with `code`: {item[:80]!r}")
    return m.group(1)


KEYS = {"label": bullet_label, "code": bullet_code}


def one_sentence_per_line(text):
    """The bullet's text with a line break after each sentence (Markdown
    joins them back: the rendered page is the same)."""
    parts = SENTENCE_END.split(text)
    out = [parts[0]]
    for p in parts[1:]:
        # No break inside bold, a quote, a code span or a bracket.
        inside = (
            out[-1].count("**") % 2
            or out[-1].count('"') % 2
            or out[-1].count("`") % 2
            or out[-1].count("(") != out[-1].count(")")
            or out[-1].count("[") != out[-1].count("]")
        )
        if inside or BLOCK_START.match(p):
            out[-1] += " " + p
        else:
            out.append(p)
    return out[0] + "".join("\n  " + p for p in out[1:])


def id_key(row):
    m = ID_CELL.match(first_cell(row))
    if not m:
        raise SystemExit(f"a row without an ID like RT-1: {row[:80]!r}")
    return (m.group(1), int(m.group(2)))


def sort_id_tables(lines, heading):
    """Sort the body rows of every table in the section by ID, in place;
    the IDs as they were, table by table."""
    at = [i for i, l in enumerate(lines) if l == heading]
    if len(at) != 1:
        raise SystemExit(f"want one heading {heading!r}, found {len(at)}")
    level = len(heading) - len(heading.lstrip("#"))
    before = []
    fence = None
    i = at[0] + 1
    while i < len(lines):
        l = lines[i]
        # A `#` line inside a code block is not a heading.
        f = re.match(r"\s*(`{3,}|~{3,})", l)
        if f:
            if fence is None:
                fence = f.group(1)
            elif f.group(1)[0] == fence[0] and len(f.group(1)) >= len(fence):
                fence = None
            i += 1
            continue
        if fence is not None:
            i += 1
            continue
        h = HEADING.match(l)
        if h and len(h.group(1)) <= level:
            break
        if l.lstrip().startswith("|") and i + 1 < len(lines) and TABLE_SEP.match(lines[i + 1].strip()):
            start = end = i + 2
            while end < len(lines) and lines[end].lstrip().startswith("|"):
                end += 1
            # Only a table whose first column is the ID is kept in ID order.
            if first_cell(l) == "ID":
                body = lines[start:end]
                before.append([first_cell(r) for r in body])
                lines[start:end] = sorted(body, key=id_key)
            # A row that does not start with `|` would end the table early
            # and leave the rest unchecked: refuse it.
            if end < len(lines) and lines[end].strip() and not lines[end].startswith("#"):
                raise SystemExit(f"{heading}: a table that goes on without a leading `|` at line {end + 1}")
            i = end
            continue
        i += 1
    if not before:
        raise SystemExit(f"{heading}: no table")
    return before


def sort_bullets(lines, heading, key, reflow=True):
    """Sort the first `- **label**` list of the section, in place."""
    at = [i for i, l in enumerate(lines) if l == heading]
    if len(at) != 1:
        raise SystemExit(f"want one heading {heading!r}, found {len(at)}")
    i = at[0] + 1
    while i < len(lines) and not lines[i].startswith("- "):
        if lines[i].startswith("#"):
            raise SystemExit(f"{heading}: no list")
        i += 1
    start = i
    items = []
    while i < len(lines):
        l = lines[i]
        # Without reflow, a blank line followed by an indented one is still
        # the bullet's (an indented paragraph of it).
        more = not reflow and l == "" and i + 1 < len(lines) and lines[i + 1].startswith("  ")
        if not (l.startswith("- ") or l.startswith("  ") or more):
            break
        if l.startswith("- "):
            items.append([l.rstrip()])
        else:
            items[-1].append(l if not reflow else l.strip())
        i += 1
    if not reflow:
        # A list that goes on after a blank line (a loose list) or a line
        # without indent would be sorted only in part: refuse it.
        j = i
        while j < len(lines) and lines[j] == "":
            j += 1
        if j < len(lines) and lines[j].startswith("- "):
            raise SystemExit(f"{heading}: a loose list (a blank line between bullets) at line {j + 1}")
        while items and items[-1][-1] == "":
            items[-1].pop()
            i -= 1
        keyed = sorted(items, key=lambda parts: KEYS[key](parts[0]))
        lines[start:i] = [l for parts in keyed for l in parts]
        return [KEYS[key](parts[0]) for parts in items]
    joined = [" ".join(parts) for parts in items]
    new = [one_sentence_per_line(t) for t in sorted(joined, key=KEYS[key])]
    lines[start:i] = "\n".join(new).split("\n")
    return [KEYS[key](t) for t in joined]


def sentences(text):
    out = Counter()
    for s in re.split(r"(?<=[.;:!?])\s+|\n|\s\|\s", text):
        s = re.sub(r"^(- |\| )", "", s.strip())
        if s:
            out[s] += 1
    return out


def main():
    check = "--check" in sys.argv[1:]
    files = sorted({f for f, _ in TABLES} | {f for f, _, _, _ in BULLETS} | {f for f, _ in ID_TABLES})
    bad = []
    for name in files:
        path = ROOT / name
        old = path.read_text(encoding="utf-8")
        lines = old.split("\n")
        for f, header in TABLES:
            if f == name:
                before = sort_table(lines, header)
                if before != sorted(before):
                    bad.append(f"{name}: the table {header[:40]!r}")
        for f, heading, key, reflow in BULLETS:
            if f == name:
                before = sort_bullets(lines, heading, key, reflow)
                if before != sorted(before):
                    bad.append(f"{name}: the list under {heading!r}")
        for f, heading in ID_TABLES:
            if f == name:
                for ids in sort_id_tables(lines, heading):
                    if ids != sorted(ids, key=lambda c: id_key(f"| {c} |")):
                        bad.append(f"{name}: a table under {heading!r} ({ids[0]}, ...)")
        new = "\n".join(lines)
        if sentences(old) != sentences(new):
            lost = list((sentences(old) - sentences(new)).elements())
            raise SystemExit(f"{name}: a sentence would change: {lost[:3]}")
        if check:
            if new != old and not bad:
                bad.append(f"{name}: line breaks inside a sorted list")
        elif new != old:
            path.write_text(new, encoding="utf-8")
            print(f"sorted {name}")
    if check and bad:
        print("out of order (run python3 -I scripts/docs/sort_rows.py):")
        for b in bad:
            print("  " + b)
        sys.exit(1)


if __name__ == "__main__":
    main()
