#!/usr/bin/env python3
"""Bullets and paragraphs over 2,000 characters in docs/dev/connector.md.

Run: python3 -I scripts/docs/long_bullets.py [--check | --update]

Git merges line by line, and a bullet is one line (or one bullet of several
lines that most pull requests rewrite together). Two pull requests that
change the same long bullet conflict, so a bullet or paragraph over 2,000
characters is cut into shorter ones whenever a pull request changes it
(C98, #1813).

How "changes it" is decided, without the pull request's base (CI checks
out one commit): scripts/docs/long_bullets.txt pins each long bullet and
paragraph that was in the doc when this check came in (17 Dec 2026), by a
hash of its words (white space folded, so a line break moved inside it is
not a change, unless the new line starts like a bullet or a heading).
The pins are not a security boundary: a pull request could add one, which
shows in its diff of long_bullets.txt. A long one whose hash is pinned is untouched and passes. A
long one whose hash is not pinned is new or was changed: the check fails
and names its line. A bullet that is cut, or shortened to 2,000 characters
or less, needs no pin; its old pin is then left over, which the check only
counts (--update removes left-over pins; it never adds one).

What counts: a bullet (`- ` or `1. `, its indented lines with it; a bullet
inside a bullet is its own), and a paragraph (lines up to a blank line), not
headings, table rows or code blocks.

--check (also run by scripts/ci/order-checks.py) changes nothing, prints how
many long ones are left, and exits 1 when one is not pinned. Without an
option it prints the same and changes nothing. Standard library only.
"""

import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOC = "docs/dev/connector.md"
PINS = "scripts/docs/long_bullets.txt"
LIMIT = 2000
BULLET = re.compile(r"^(\s*)(?:[-*+]|\d+[.)]) ")
HEADING = re.compile(r"^#{1,6}\s")


def units(text):
    """[(line number, text)] of every bullet and paragraph, white space
    folded, outside code blocks and tables. A line that goes on a bullet or
    paragraph stays in it whatever it starts with (`#1495)`, `|`), so
    moving a line break inside one changes nothing; only a heading (`#`
    and a space) or a new bullet ends it without a blank line."""
    out = []
    cur = None  # [indent, line number, words]
    fence = None
    for n, line in enumerate(text.split("\n"), 1):
        f = re.match(r"\s*(`{3,}|~{3,})", line)
        if f:
            if fence is None:
                fence = f.group(1)
            elif f.group(1)[0] == fence[0] and len(f.group(1)) >= len(fence):
                fence = None
            cur = None
            continue
        if fence is not None:
            continue
        if not line.strip():
            cur = None
            continue
        m = BULLET.match(line)
        if m:
            cur = [len(m.group(1)), n, line.strip()]
            out.append(cur)
            continue
        if HEADING.match(line):
            cur = None
            continue
        if cur is not None and (cur[0] < 0 or line.startswith(" " * (cur[0] + 2))):
            cur[2] += " " + line.strip()
            continue
        if line.lstrip().startswith("|"):
            cur = None
            continue
        cur = [-1, n, line.strip()]
        out.append(cur)
    return [(n, " ".join(words.split())) for _, n, words in out]


def pin_of(words):
    return hashlib.sha256(words.encode("utf-8")).hexdigest()[:16]


def read_pins(path):
    pins = []
    for line in path.read_text(encoding="utf-8").split("\n"):
        if line.strip() and not line.startswith("#"):
            pins.append(line.split()[0])
    return pins


def judge(text, pins):
    """(the long ones as [(line, chars, pinned)], the pins left over)."""
    pinned = set(pins)
    long = [(n, len(w), pin_of(w) in pinned) for n, w in units(text) if len(w) > LIMIT]
    present = {pin_of(w) for _, w in units(text)}
    return long, [p for p in pins if p not in present]


def main(argv):
    doc = (ROOT / DOC).read_text(encoding="utf-8")
    pins_path = ROOT / PINS
    pins = read_pins(pins_path)
    long, stale = judge(doc, pins)
    new = [(n, c) for n, c, ok in long if not ok]
    print(f"{DOC}: {len(long)} bullets and paragraphs over {LIMIT:,} characters left"
          f" ({len(long) - len(new)} untouched since 17 Dec 2026)")
    if stale:
        print(f"{PINS}: {len(stale)} pins of cut bullets left over (--update removes them)")
    if "--update" in argv[1:] and stale:
        keep = [l for l in pins_path.read_text(encoding="utf-8").split("\n")
                if not (l.strip() and not l.startswith("#") and l.split()[0] in stale)]
        pins_path.write_text("\n".join(keep), encoding="utf-8")
    for n, c in new:
        print(f"{DOC} line {n}: {c:,} characters, changed by this pull request or new:"
              f" cut it into bullets of {LIMIT:,} characters or less")
    if "--check" in argv[1:] and new:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
